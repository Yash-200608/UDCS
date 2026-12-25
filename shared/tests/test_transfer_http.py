"""A busy controller (503 or 429 with Retry-After) is waited for, not hammered."""

from __future__ import annotations

import hashlib

import httpx
import pytest

from udcs_shared import transfer_http
from udcs_shared.transfer import TransferError


def _controller(data: bytes, refusals: int) -> tuple[httpx.Client, list[str]]:
    seen: list[str] = []

    def handle(request: httpx.Request) -> httpx.Response:
        seen.append(request.method)
        if request.method == "PUT":
            if seen.count("PUT") <= refusals:
                return httpx.Response(503, headers={"Retry-After": "5"}, json={"detail": "busy"})
            return httpx.Response(200, json={"received": len(data)})
        if request.url.path.endswith("/complete"):
            return httpx.Response(200, json={})
        return httpx.Response(200, json={"upload_id": "u1", "chunk_bytes": 1 << 20, "received": 0})

    return httpx.Client(transport=httpx.MockTransport(handle), base_url="http://c"), seen


def _file(tmp_path, data: bytes):
    path = tmp_path / "blob"
    path.write_bytes(data)
    return path


def test_the_uploader_waits_as_long_as_it_is_told(tmp_path, monkeypatch):
    waits: list[float] = []
    monkeypatch.setattr(transfer_http.time, "sleep", waits.append)
    data = b"some bytes"
    http, _ = _controller(data, refusals=3)
    stats = transfer_http.ChunkedUploader(http).upload(
        _file(tmp_path, data), sha256=hashlib.sha256(data).hexdigest()
    )
    assert stats.size == len(data) and waits == [5, 5, 5]


def test_the_uploader_still_gives_up(tmp_path, monkeypatch):
    waits: list[float] = []
    monkeypatch.setattr(transfer_http.time, "sleep", waits.append)
    data = b"some bytes"
    http, _ = _controller(data, refusals=100)
    with pytest.raises(TransferError, match="busy"):
        transfer_http.ChunkedUploader(http, retries=2).upload(_file(tmp_path, data))
    assert waits == [5, 5]
