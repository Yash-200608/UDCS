"""The client asks about many files at once, and still works with a controller that
cannot answer that."""

from __future__ import annotations

import hashlib
import json

import httpx
import pytest

from udcs_shared.transfer import TransferError
from udcs_shared.transfer_http import owned_blobs


def _refs(count: int) -> list[tuple[str, int]]:
    return [(hashlib.sha256(str(i).encode()).hexdigest(), i) for i in range(count)]


def _http(reply) -> tuple[httpx.Client, list[list[dict]]]:
    batches: list[list[dict]] = []

    def handle(request: httpx.Request) -> httpx.Response:
        assert request.method == "POST" and request.url.path == "/api/v1/blobs/check"
        batches.append(json.loads(request.content)["blobs"])
        return reply(batches[-1])

    transport = httpx.MockTransport(handle)
    return httpx.Client(base_url="https://c/api/v1", transport=transport), batches


def _owns_even(batch):
    return httpx.Response(200, json={"owned": [b["sha256"] for b in batch if b["size"] % 2 == 0]})


def test_files_are_asked_about_in_bounded_batches_once_each():
    refs = _refs(1201)
    http, batches = _http(_owns_even)
    owned = owned_blobs(http, refs + refs[:10])
    assert [len(b) for b in batches] == [500, 500, 201]
    assert owned == {sha for sha, size in refs if size % 2 == 0}


def test_nothing_to_ask_sends_nothing():
    http, batches = _http(_owns_even)
    assert owned_blobs(http, []) == set() and batches == []


@pytest.mark.parametrize("code", [404, 405])
def test_an_older_controller_means_ask_file_by_file(code):
    http, batches = _http(lambda _b: httpx.Response(code, json={"detail": "no"}))
    assert owned_blobs(http, _refs(1200)) == set() and len(batches) == 1


@pytest.mark.parametrize("body", [b"<html>", b"[]", b'{"owned": 5}', b'{"owned": [1, {}]}', b"{}"])
def test_an_answer_that_is_not_one_means_ask_file_by_file(body):
    http, _ = _http(lambda _b: httpx.Response(200, content=body))
    assert owned_blobs(http, _refs(3)) == set()


def test_a_hash_that_was_not_asked_about_is_ignored():
    http, _ = _http(lambda _b: httpx.Response(200, json={"owned": ["f" * 64]}))
    assert owned_blobs(http, _refs(3)) == set()


@pytest.mark.parametrize("code", [401, 403, 413, 500])
def test_other_failures_are_not_hidden(code):
    http, _ = _http(lambda _b: httpx.Response(code, json={"detail": "no"}))
    with pytest.raises(TransferError):
        owned_blobs(http, _refs(3))
