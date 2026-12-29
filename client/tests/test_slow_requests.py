"""Verifying and publishing take time in proportion to size, so they outlast the client's
ordinary 30 s: a 2 GiB file is hashed, and a PyTorch environment names 16,000 files."""

from __future__ import annotations

import hashlib

import httpx

from udcs_client.api import Api
from udcs_shared.packages import PackageManifest
from udcs_shared.transfer_http import ChunkedUploader


def _http(seen: dict) -> httpx.Client:
    def handle(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        seen[path.rsplit("/", 1)[-1]] = request.extensions["timeout"]["read"]
        if path.endswith("/uploads"):
            return httpx.Response(200, json={"upload_id": "u1", "chunk_bytes": 10, "received": 0})
        if request.method == "PUT":
            return httpx.Response(200, json={"received": 3})
        if path.endswith("/packages"):
            return httpx.Response(201, json={"digest": "d"})
        return httpx.Response(200, json={})

    return httpx.Client(
        base_url="https://controller/api/v1", transport=httpx.MockTransport(handle), timeout=30
    )


def test_completing_an_upload_waits_for_the_whole_file_hash(tmp_path):
    (tmp_path / "f").write_bytes(b"abc")
    seen: dict = {}
    ChunkedUploader(_http(seen)).upload(tmp_path / "f")
    assert seen["complete"] >= 600
    assert seen["uploads"] == 30, "ordinary requests keep the ordinary limit"


def test_a_node_does_not_wait_that_long(tmp_path):
    """A node uploads on the thread that renews its leases."""
    (tmp_path / "f").write_bytes(b"abc")
    seen: dict = {}
    ChunkedUploader(_http(seen), complete_timeout=None).upload(tmp_path / "f")
    assert seen["complete"] == 30


def test_publishing_waits_for_a_manifest_of_many_files(monkeypatch):
    seen: dict = {}
    api = Api.__new__(Api)
    api.http, api.send_token, api.token = _http(seen), False, None
    digest = hashlib.sha256(b"x").hexdigest()
    manifest = PackageManifest.model_validate(
        {
            "schema_version": 1,
            "kind": "dataset",
            "name": "d",
            "version": "1",
            "files": [{"path": "a", "sha256": digest, "size": 1}],
        }
    )
    api.register(manifest)
    assert seen["packages"] >= 600
