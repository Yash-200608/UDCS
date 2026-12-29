"""The workspace's Register with the batched ownership check, through the real portal,
client library and controller. A transport wrapper under the portal's controller client
counts the requests, answers as an older controller would, and cuts the network."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field

import httpx
import pytest
from fastapi.testclient import TestClient

from udcs_portal.app import TEMPLATES
from udcs_portal.routes import auth, workspace
from udcs_web_common.app import create_web_app

BOUNDARY = "----udcsTestBoundary"
CT = f"multipart/form-data; boundary={BOUNDARY}"
UPLOADS = "/api/v1/blobs/uploads"
CHECK = "/api/v1/blobs/check"
CHUNK = 65536

SPEC = b"""
[project]
name = "demo"
version = "1.0"

[entry]
script = "main.py"

[files]
include = ["**/*.py", "**/*.bin"]
"""
FILES = {"udcs.toml": SPEC, "main.py": b"print(1)\n", "a.py": b"A = 1\n", "b.py": b"B = 2\n"}
SENT = ("main.py", "a.py", "b.py")  # udcs.toml describes the package; it is not in it


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@dataclass
class Wire(httpx.BaseTransport):
    inner: httpx.BaseTransport | None = None
    seen: list[httpx.Request] = field(default_factory=list)
    old_controller: int | None = None
    cut: Callable[[httpx.Request], bool] = lambda _request: False
    down: bool = False

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        self.down = self.down or self.cut(request)
        if self.down:
            raise httpx.ConnectError("network is down", request=request)
        self.seen.append(request)
        if self.old_controller and request.url.path == CHECK:
            return httpx.Response(self.old_controller, json={"detail": "no"}, request=request)
        return self.inner.handle_request(request)

    def clear(self) -> None:
        self.seen.clear()
        self.cut, self.down = (lambda _request: False), False

    def begun(self) -> list[str]:
        return [
            json.loads(r.content)["sha256"]
            for r in self.seen
            if r.method == "POST" and r.url.path == UPLOADS
        ]

    def chunks(self) -> list[int]:
        return [int(r.url.params["offset"]) for r in self.seen if r.method == "PUT"]

    def count(self, method: str, suffix: str) -> int:
        return sum(1 for r in self.seen if r.method == method and r.url.path.endswith(suffix))


@pytest.fixture
def portal_app(portal_settings, http_factory, clock):
    return create_web_app(
        portal_settings,
        name="UDCS",
        routers=[auth.router, workspace.router],
        template_dirs=[TEMPLATES],
        http_factory=http_factory,
        clock=clock,
        csrf_failure=auth.csrf_failure,
    )


@pytest.fixture
def signed_in(portal_app, h) -> Iterator[Callable]:
    clients: list[TestClient] = []

    def _signed_in(username: str = "ada"):
        client = TestClient(portal_app, base_url=h.PUBLIC, follow_redirects=False)
        client.__enter__()
        clients.append(client)
        browser = h.Browser(client)
        assert browser.signin(username).status_code == 303
        return browser

    yield _signed_in
    for client in reversed(clients):
        client.__exit__(None, None, None)


@pytest.fixture
def wire(portal_app, signed_in) -> Callable[[], Wire]:
    """Wraps the portal's controller client once the application has started."""

    def _wrap() -> Wire:
        http = portal_app.state.http
        if not isinstance(http._transport, Wire):
            http._transport = Wire(inner=http._transport)
        return http._transport

    return _wrap


def _token(browser) -> str:
    return browser.csrf_from(browser.get("/projects/open"))


def open_project(browser, files: dict[str, bytes]) -> str:
    body = b""
    for name, data in files.items():
        disposition = f'Content-Disposition: form-data; name="files"; filename="proj/{name}"'
        body += f"--{BOUNDARY}\r\n{disposition}\r\n\r\n".encode() + data + b"\r\n"
    body += f"--{BOUNDARY}--\r\n".encode()
    headers = {"Content-Type": CT, "X-CSRF-Token": _token(browser)}
    response = browser.post("/projects/open", content=body, headers=headers)
    assert response.status_code == 303, response.text[:400]
    return response.headers["location"]


def register(browser, url: str) -> httpx.Response:
    return browser.post(f"{url}/register", data={"csrf": _token(browser)})


def registered(browser, url: str) -> None:
    response = register(browser, url)
    assert response.status_code == 200 and "Registered" in response.text, response.text[:600]


def test_files_already_held_are_not_begun_again(signed_in, wire):
    browser = signed_in()
    url = open_project(browser, FILES)
    log = wire()
    registered(browser, url)
    log.clear()
    registered(browser, url)
    assert log.count("POST", "/blobs/check") == 1
    assert log.begun() == [] and log.chunks() == [] and log.count("POST", "/complete") == 0
    assert log.count("POST", "/packages") == 1


def test_only_the_missing_files_are_uploaded(signed_in, wire):
    browser = signed_in()
    log = wire()
    registered(browser, open_project(browser, FILES))
    log.clear()
    new = {"c.py": b"C = 3\n", "d.py": b"D = 4\n"}
    registered(browser, open_project(browser, {**FILES, **new}))
    assert sorted(log.begun()) == sorted(sha(data) for data in new.values())
    assert log.chunks() == [0, 0] and log.count("POST", "/complete") == 2
    assert log.count("POST", "/packages") == 1


def test_the_next_register_resumes_an_interrupted_upload(signed_in, wire, controller):
    controller.state.settings = controller.state.settings.model_copy(
        update={"package_policy_json": json.dumps({"chunk_bytes": CHUNK})}
    )
    blocks = (hashlib.sha256(str(i).encode()).digest() for i in range((3 * CHUNK) // 32 + 4))
    big = b"".join(blocks)[: 3 * CHUNK + 100]
    browser = signed_in()
    url = open_project(browser, {"udcs.toml": SPEC, "main.py": b"print(1)\n", "data.bin": big})
    log = wire()
    log.cut = lambda r: r.method == "PUT" and r.url.params["offset"] == str(2 * CHUNK)
    response = register(browser, url)
    assert response.status_code == 502 and "cannot reach the controller" in response.text
    assert log.count("POST", "/packages") == 0
    log.clear()
    registered(browser, url)
    assert log.begun() == [sha(big), sha(b"print(1)\n")]
    assert log.chunks()[:2] == [2 * CHUNK, 3 * CHUNK], log.chunks()


@pytest.mark.parametrize("status", [404, 405])
def test_an_older_controller_is_asked_file_by_file(signed_in, wire, status):
    browser = signed_in()
    url = open_project(browser, FILES)
    log = wire()
    log.old_controller = status
    registered(browser, url)
    assert log.count("POST", "/blobs/check") == 1
    assert len(log.begun()) == len(SENT) and len(log.chunks()) == len(SENT)
    log.clear()
    registered(browser, url)
    assert log.count("POST", "/blobs/check") == 1
    assert len(log.begun()) == len(SENT) and log.chunks() == []


def test_another_user_still_uploads_the_same_content(signed_in, wire):
    first = signed_in("ada")
    log = wire()
    registered(first, open_project(first, FILES))
    second = signed_in("sam")
    url = open_project(second, FILES)
    log.clear()
    registered(second, url)
    assert log.count("POST", "/blobs/check") == 1
    assert sorted(log.begun()) == sorted(sha(FILES[name]) for name in SENT)
    assert len(log.chunks()) == len(SENT) and log.count("POST", "/complete") == len(SENT)


def test_content_in_two_paths_is_sent_once(signed_in, wire):
    same = b"SAME = 1\n"
    browser = signed_in()
    files = {"udcs.toml": SPEC, "main.py": b"print(1)\n", "x/i.py": same, "y/i.py": same}
    url = open_project(browser, files)
    log = wire()
    registered(browser, url)
    assert log.begun().count(sha(same)) == 1, log.begun()
    assert len(log.chunks()) == 2
