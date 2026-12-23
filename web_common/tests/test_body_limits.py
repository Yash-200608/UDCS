"""Request bodies are bounded before anything parses them (review finding M1).

FastAPI parses a route's `Form()` body BEFORE any dependency runs, so the CSRF check
cannot be what bounds it: the body limit and the form limits must. These tests drive the
ASGI app directly with a counting `receive`, so they can say exactly how many body bytes
the app pulled off the connection.
"""

from __future__ import annotations

import asyncio
import json

import pytest
import starlette.formparsers

import udcs_web_common.app

BODY_LIMIT = 64 * 1024
PUBLIC_HOST = "portal.test"
CHUNK = 8 * 1024


class Wire:
    """One request on a fake connection: the body arrives in CHUNK-sized messages."""

    def __init__(self, body: bytes) -> None:
        self.chunks = [body[i : i + CHUNK] for i in range(0, len(body), CHUNK)] or [b""]
        self.consumed = 0
        self.status: int | None = None
        self.headers: dict[str, str] = {}
        self.body = b""

    async def receive(self) -> dict:
        if not self.chunks:
            await asyncio.sleep(3600)  # a real client would wait; the app must not need this
        chunk = self.chunks.pop(0)
        self.consumed += len(chunk)
        return {"type": "http.request", "body": chunk, "more_body": bool(self.chunks)}

    async def send(self, message: dict) -> None:
        if message["type"] == "http.response.start":
            self.status = message["status"]
            self.headers = {k.decode().lower(): v.decode() for k, v in message["headers"]}
        elif message["type"] == "http.response.body":
            self.body += message.get("body", b"")


def post(
    app,
    path: str,
    body: bytes,
    content_type: str,
    *,
    declare_length: bool = True,
    extra: dict[str, str] | None = None,
) -> Wire:
    headers = {
        "host": PUBLIC_HOST,
        "origin": "https://" + PUBLIC_HOST,
        "sec-fetch-site": "same-origin",
        "content-type": content_type,
        **(extra or {}),
    }
    if declare_length:
        headers["content-length"] = str(len(body))
    else:
        headers["transfer-encoding"] = "chunked"
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "https",
        "path": path,
        "raw_path": path.encode(),
        "query_string": b"",
        "root_path": "",
        "headers": [(k.encode(), v.encode()) for k, v in headers.items()],
        "client": ("192.0.2.10", 50000),
        "server": (PUBLIC_HOST, 443),
    }
    wire = Wire(body)
    asyncio.run(asyncio.wait_for(app(scope, wire.receive, wire.send), timeout=10))
    return wire


def assert_security_headers(wire: Wire) -> None:
    assert wire.headers["content-security-policy"].startswith("default-src 'self'")
    assert wire.headers["x-content-type-options"] == "nosniff"
    assert wire.headers["x-frame-options"] == "DENY"
    assert wire.headers["cache-control"] == "no-store"
    assert len(wire.headers["x-request-id"]) == 32


@pytest.fixture
def spooled(monkeypatch) -> list[object]:
    """Every temporary file Starlette's multipart parser creates for an upload."""
    made: list[object] = []
    real = starlette.formparsers.SpooledTemporaryFile

    def recording(*args, **kwargs):
        handle = real(*args, **kwargs)
        made.append(handle)
        return handle

    monkeypatch.setattr(starlette.formparsers, "SpooledTemporaryFile", recording)
    return made


def multipart_with_file(size: int, csrf: str = "tok") -> tuple[bytes, str]:
    boundary = "udcsboundary7"
    body = (
        (
            f"--{boundary}\r\n"
            'Content-Disposition: form-data; name="csrf"\r\n\r\n'
            f"{csrf}\r\n"
            f"--{boundary}\r\n"
            'Content-Disposition: form-data; name="username"\r\n\r\n'
            "ada\r\n"
            f"--{boundary}\r\n"
            'Content-Disposition: form-data; name="password"\r\n\r\n'
            "pw\r\n"
            f"--{boundary}\r\n"
            'Content-Disposition: form-data; name="upload"; filename="big.bin"\r\n'
            "Content-Type: application/octet-stream\r\n\r\n"
        ).encode()
        + b"x" * size
        + f"\r\n--{boundary}--\r\n".encode()
    )
    return body, f"multipart/form-data; boundary={boundary}"


def test_body_limit_is_64_kib():
    assert getattr(udcs_web_common.app, "BODY_LIMIT", None) == BODY_LIMIT


@pytest.mark.parametrize("declare_length", [True, False])
def test_oversized_urlencoded_signin_is_413_with_headers_and_bounded(web_app, declare_length):
    # Every field is under max_part_size and there are few of them, so only the body
    # limit can stop this one (600 KB in 15 KB fields).
    body = b"csrf=x&username=ada&password=pw" + b"".join(
        b"&f%d=" % i + b"p" * (15 * 1024) for i in range(40)
    )
    wire = post(
        web_app,
        "/signin",
        body,
        "application/x-www-form-urlencoded",
        declare_length=declare_length,
    )
    assert wire.status == 413
    assert_security_headers(wire)
    # A declared length is refused before any byte is read; a chunked body is cut off
    # within one chunk of the limit.
    assert wire.consumed <= BODY_LIMIT + CHUNK
    if declare_length:
        assert wire.consumed == 0
    assert len(web_app.state.store) == 0


@pytest.mark.parametrize("declare_length", [True, False])
def test_multipart_upload_to_signin_is_refused_bounded_and_nothing_spooled(
    web_app, spooled, declare_length
):
    body, content_type = multipart_with_file(2 * 1024 * 1024)
    wire = post(web_app, "/signin", body, content_type, declare_length=declare_length)
    assert wire.status in (400, 413)
    assert_security_headers(wire)
    assert wire.consumed <= BODY_LIMIT + CHUNK
    assert spooled == []  # max_files=0: the file part is refused before it is buffered
    assert len(web_app.state.store) == 0


def test_small_multipart_file_is_refused_too(web_app, spooled):
    """Under the size limit, a file part is still refused (form_limits max_files=0)."""
    body, content_type = multipart_with_file(16)
    wire = post(web_app, "/signin", body, content_type)
    assert wire.status == 400
    assert_security_headers(wire)
    assert spooled == []


def test_multipart_to_a_route_without_form_params_is_refused_unread(web_app, spooled):
    """/signout declares no Form() parameters, so only the CSRF dependency could read the
    body, and it never parses multipart: no header token, refused, nothing read."""
    body, content_type = multipart_with_file(32 * 1024)
    wire = post(web_app, "/signout", body, content_type)
    assert wire.status == 403
    assert_security_headers(wire)
    assert wire.consumed == 0
    assert spooled == []


def test_too_many_urlencoded_fields_are_refused(web_app):
    body = "&".join(f"f{i}=1" for i in range(500)).encode()
    wire = post(web_app, "/signin", body, "application/x-www-form-urlencoded")
    assert wire.status == 400
    assert_security_headers(wire)


def test_per_route_override_allows_a_larger_body_only_there(browser, h):
    assert browser.signin().status_code == 303
    csrf = browser.page_csrf("/")
    payload = b"y" * 150_000  # over BODY_LIMIT, under /big's own 200 KB
    ok = browser.post(
        "/big",
        content=payload,
        headers={"X-CSRF-Token": csrf, "Content-Type": "application/octet-stream"},
    )
    assert ok.status_code == 200, ok.text
    assert ok.text == "150000"
    too_big = browser.post(
        "/big",
        content=b"y" * 250_000,
        headers={"X-CSRF-Token": csrf, "Content-Type": "application/octet-stream"},
    )
    assert too_big.status_code == 413
    elsewhere = browser.post(
        "/echo-json",
        content=json.dumps({"value": "z" * 150_000}).encode(),
        headers={"X-CSRF-Token": csrf, "Content-Type": "application/json"},
    )
    assert elsewhere.status_code == 413
    assert h.ECHOED == []


# -- CSRF token source -------------------------------------------------------------------


def test_json_post_with_csrf_header_is_accepted(browser, h):
    assert browser.signin().status_code == 303
    csrf = browser.page_csrf("/")
    response = browser.post(
        "/echo-json",
        content=json.dumps({"value": "js"}).encode(),
        headers={"X-CSRF-Token": csrf, "Content-Type": "application/json"},
    )
    assert response.status_code == 200, response.text
    assert h.ECHOED == ["js"]


def test_json_post_with_token_only_in_body_is_refused(browser, h):
    assert browser.signin().status_code == 303
    csrf = browser.page_csrf("/")
    response = browser.post(
        "/echo-json",
        content=json.dumps({"csrf": csrf, "value": "js"}).encode(),
        headers={"Content-Type": "application/json"},
    )
    assert response.status_code == 403
    assert h.ECHOED == []


def test_multipart_form_field_token_is_not_accepted(browser, h):
    """A token in a multipart field is ignored: multipart needs the X-CSRF-Token header."""
    assert browser.signin().status_code == 303
    csrf = browser.page_csrf("/")
    response = browser.post("/echo", files={"value": (None, "mp"), "csrf": (None, csrf)})
    assert response.status_code == 403
    assert h.ECHOED == []
    with_header = browser.post(
        "/echo", files={"value": (None, "mp")}, headers={"X-CSRF-Token": csrf}
    )
    assert with_header.status_code == 200, with_header.text
    assert h.ECHOED == ["mp"]


def test_urlencoded_form_field_token_still_works(browser, h):
    assert browser.signin().status_code == 303
    csrf = browser.page_csrf("/")
    response = browser.post(
        "/echo",
        content=f"csrf={csrf}&value=form".encode(),
        headers={"Content-Type": "application/x-www-form-urlencoded; charset=UTF-8"},
    )
    assert response.status_code == 200, response.text
    assert h.ECHOED == ["form"]
