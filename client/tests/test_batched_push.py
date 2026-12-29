"""`udcs push` with the batched ownership check, through the real client and controller.

Every request the CLI sends passes a transport wrapper, so the tests count what really
went out, can answer as an older controller would, and can cut the network.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable
from dataclasses import dataclass, field

import httpx
import pytest

from udcs_client.output import Exit

UPLOADS = "/api/v1/blobs/uploads"
CHECK = "/api/v1/blobs/check"
CHUNK = 65536


def _noise(length: int, seed: str) -> bytes:
    """Deterministic and incompressible."""
    blocks = (hashlib.sha256(f"{seed}{i}".encode()).digest() for i in range(length // 32 + 1))
    return b"".join(blocks)[:length]


@dataclass
class Wire(httpx.BaseTransport):
    inner: httpx.BaseTransport | None = None
    seen: list[httpx.Request] = field(default_factory=list)
    answers: list[tuple[str, str, httpx.Response]] = field(default_factory=list)
    old_controller: int | None = None  # status for the route it does not have
    cut: Callable[[httpx.Request], bool] = lambda _request: False
    down: bool = False

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        self.down = self.down or self.cut(request)
        if self.down:
            raise httpx.ConnectError("network is down", request=request)
        self.seen.append(request)
        if self.old_controller and request.url.path == CHECK:
            return httpx.Response(self.old_controller, json={"detail": "no"}, request=request)
        response = self.inner.handle_request(request)
        if request.url.path == CHECK:
            response.read()
            self.answers.append((request.method, request.url.path, response))
        return response

    def clear(self) -> None:
        self.seen.clear()
        self.answers.clear()
        self.cut, self.down = (lambda _request: False), False

    def begun(self) -> list[str]:
        """The hash of every per-file begin."""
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
def wire(logged_in) -> Wire:
    transport = Wire()
    factory = logged_in.factory

    def wrapped(server, ca_bundle, token):
        http = factory(server, ca_bundle, token)
        transport.inner, http._transport = http._transport, transport
        return http

    logged_in.factory = wrapped
    return transport


@pytest.fixture
def make(tmp_path, h):
    spec = h.SPEC.replace('["**/*.py"]', '["**/*.py", "**/*.bin"]')

    def _make(files: dict[str, bytes], *, version: str = "1.0"):
        root = tmp_path / f"proj-{version}"
        return h.write_project(
            root, files, spec.replace('version = "1.0"', f'version = "{version}"')
        )

    return _make


FILES = {"main.py": b"print('hi')\n", "a.py": b"A = 1\n", "b.py": b"B = 2\n"}


def _push(run, project):
    result = run("push", "-C", str(project), "--yes")
    assert result.code == 0, result.err
    assert "registered" in result.out
    return result


def test_files_already_held_are_not_begun_again(logged_in, wire, make):
    project = make(FILES)
    _push(logged_in, project)
    wire.clear()
    again = _push(logged_in, project)
    assert wire.count("POST", "/blobs/check") == 1
    assert wire.begun() == [] and wire.chunks() == []
    assert wire.count("POST", "/complete") == 0 and wire.count("POST", "/packages") == 1
    assert "uploaded 0 files" in again.out


def test_only_the_missing_files_are_uploaded(logged_in, wire, make, h):
    _push(logged_in, make(FILES))
    wire.clear()
    new = {"c.py": b"C = 3\n", "d.py": b"D = 4\n"}
    result = _push(logged_in, make({**FILES, **new}, version="2.0"))
    assert sorted(wire.begun()) == sorted(h.sha(data) for data in new.values())
    assert wire.chunks() == [0, 0] and wire.count("POST", "/complete") == 2
    assert wire.count("POST", "/packages") == 1 and "uploaded 2 files" in result.out


def test_the_next_push_resumes_an_interrupted_upload(logged_in, wire, make, app, h):
    app.state.settings = app.state.settings.model_copy(
        update={"package_policy_json": json.dumps({"chunk_bytes": CHUNK})}
    )
    big = _noise(3 * CHUNK + 100, "big")
    project = make({"main.py": b"print(1)\n", "data.bin": big})
    # The network goes away at the third chunk and stays away.
    wire.cut = lambda r: r.method == "PUT" and r.url.params["offset"] == str(2 * CHUNK)
    first = logged_in("push", "-C", str(project), "--yes")
    assert first.code == Exit.SERVER, first.err
    assert "data.bin" in first.err and "cannot reach the controller" in first.err
    assert wire.count("POST", "/packages") == 0
    wire.clear()
    _push(logged_in, project)
    assert wire.begun() == [h.sha(big), h.sha(b"print(1)\n")]  # main.py was never reached before
    offsets = [int(r.url.params["offset"]) for r in wire.seen if r.method == "PUT"]
    assert offsets[:2] == [2 * CHUNK, 3 * CHUNK], offsets


def test_a_network_lost_before_the_check_answers_is_reported(logged_in, wire, make):
    wire.cut = lambda r: r.url.path == CHECK
    result = logged_in("push", "-C", str(make(FILES)), "--yes")
    assert result.code == Exit.SERVER
    assert "cannot reach the controller" in result.err
    assert wire.begun() == [] and wire.count("POST", "/packages") == 0


@pytest.mark.parametrize("status", [404, 405])
def test_an_older_controller_is_asked_file_by_file(logged_in, wire, make, status):
    wire.old_controller = status
    project = make(FILES)
    _push(logged_in, project)
    assert wire.count("POST", "/blobs/check") == 1
    assert len(wire.begun()) == 3 and len(wire.chunks()) == 3
    wire.clear()
    wire.old_controller = status
    again = _push(logged_in, project)
    assert wire.count("POST", "/blobs/check") == 1
    assert len(wire.begun()) == 3 and wire.chunks() == []  # "already yours", one by one
    assert "uploaded 0 files" in again.out


def test_another_user_still_uploads_the_same_content(logged_in, wire, make):
    project = make(FILES)
    _push(logged_in, project)
    assert logged_in("login", "--username", "bob").code == 0
    wire.clear()
    result = _push(logged_in, project)
    [(_, _, answer)] = wire.answers
    assert answer.json() == {"owned": []}
    assert len(wire.begun()) == 3 and len(wire.chunks()) == 3
    assert wire.count("POST", "/complete") == 3 and "uploaded 3 files" in result.out


def test_content_in_two_paths_is_sent_once(logged_in, wire, make, h):
    same = b"SAME = 1\n"
    project = make({"main.py": b"print(1)\n", "x/__init__.py": same, "y/__init__.py": same})
    result = _push(logged_in, project)
    [check] = [r for r in wire.seen if r.url.path == CHECK]
    assert len(json.loads(check.content)["blobs"]) == 2  # asked once per content
    assert wire.begun().count(h.sha(same)) == 1, wire.begun()
    assert len(wire.chunks()) == 2 and "uploaded 2 files" in result.out
