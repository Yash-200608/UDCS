"""The CSP lint (web_common/tests/test_csp_lint.py) over FULLY rendered portal pages.

The parser is copied from that test (importlib mode forbids cross-test imports). Stub
contexts miss what real data renders, so this signs in and walks pages that include the
pool, strip and work macros with real jobs, a result, validation errors and packages.
"""

from __future__ import annotations

import hashlib
from html.parser import HTMLParser

import pytest

from udcs_client.api import Api
from udcs_shared.packages import CHUNK_RAW_SIZE_HEADER, CHUNK_SHA256_HEADER


class Violations(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.found: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "script" and not any(k == "src" and v for k, v in attrs):
            self.found.append("<script> without src")
        for key, _ in attrs:
            name = key.lower()
            if name == "style" or name.startswith("on") or name.startswith("hx-on"):
                self.found.append(f"{name} attribute on <{tag}>")
        if tag == "style":
            self.found.append("<style> element")


def violations(html: str) -> list[str]:
    parser = Violations()
    parser.feed(html)
    parser.close()
    return parser.found


POLL = {"X-UDCS-Poll": "1"}


def check(browser, path: str, status: int = 200, **kwargs) -> str:
    response = browser.get(path, **kwargs)
    assert response.status_code == status, (path, response.text[:300])
    assert violations(response.text) == [], path
    assert "<svg" in response.text or "<p" in response.text
    return response.text


@pytest.fixture
def node(controller, clock, h):
    return h.SimulatedNode(controller, clock, "SIM-01")


def test_rendered_portal_pages_pass_the_csp_lint(browser, controller, node, h, clock):
    running = h.submit_job(controller, "ada", "running one")
    node.claim()
    node.report(running["id"], "running", 100)
    paused = h.submit_job(controller, "ada", "paused one")
    node.heartbeat()
    # one node, one slot: finish the first job so the second can be claimed and paused
    node.complete(running["id"], 1000)
    node.claim()
    node.report(paused["id"], "paused", 50)
    h.submit_job(controller, "ada", "queued one")
    browser.signin("ada")

    pages = ["/", "/jobs", "/jobs?state=succeeded", "/pool/try", "/data", "/account"]
    for path in pages:
        check(browser, path)
    for job in (running["id"], paused["id"]):
        check(browser, f"/jobs/{job}")
    # the done job shows its result panel
    done = check(browser, f"/jobs/{running['id']}")
    assert "units" in done
    for path in ("/partials/pool", "/partials/work"):
        check(browser, path, headers=POLL)
        clock.advance(seconds=2)
    check(browser, f"/jobs/{paused['id']}/partials/journey", headers=POLL)
    clock.advance(seconds=2)
    check(browser, f"/jobs/{paused['id']}/partials/logs?after=0", headers=POLL)


def test_try_page_with_validation_errors_passes_the_lint(browser):
    browser.signin("sam")
    page = browser.get("/pool/try")
    data = {
        "csrf": browser.csrf_from(page),
        "kind": "cpu",
        "units": "0",
        "memory_mb": "1",
        "name": "x" * 500,
    }
    response = browser.post("/pool/try", data=data)
    assert response.status_code in (400, 422), response.status_code
    assert violations(response.text) == []
    assert 'aria-invalid="true"' in response.text


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def register(controller, h, kind: str, name: str, **fields) -> str:
    admin = h.api_client(controller, "admin")
    payload = f"{kind}:{name}".encode()
    start = admin.post("/blobs/uploads", json={"sha256": sha(payload), "size": len(payload)})
    assert start.status_code == 200, start.text
    uid = start.json()["upload_id"]
    if uid is not None:
        headers = {CHUNK_SHA256_HEADER: sha(payload), CHUNK_RAW_SIZE_HEADER: str(len(payload))}
        put = admin.put(
            f"/blobs/uploads/{uid}", params={"offset": 0}, content=payload, headers=headers
        )
        assert put.status_code == 200, put.text
        assert admin.post(f"/blobs/uploads/{uid}/complete").status_code == 200
    body = {
        "schema_version": 1,
        "kind": kind,
        "name": name,
        "version": "1",
        "files": [{"path": "f0.txt", "sha256": sha(payload), "size": len(payload)}],
        **fields,
    }
    made = admin.post("/packages", json=body)
    assert made.status_code == 201, made.text
    digest = made.json()["digest"]
    assert admin.post(f"/admin/packages/{digest}/approve").status_code == 200
    return digest


def test_data_pages_pass_the_lint(browser, controller, h):
    env = register(
        controller,
        h,
        "environment",
        "sci-py312",
        python="3.12",
        platform="win_amd64",
        lock=[{"name": "numpy", "version": "2.1.3"}],
    )
    data = register(controller, h, "dataset", "cats")
    browser.signin("sam")
    for path in ("/data", f"/data/{env}", f"/data/{data}"):
        check(browser, path)


def test_non_integer_manifest_file_size_does_not_500(browser, controller, h, monkeypatch):
    digest = register(controller, h, "dataset", "odd")
    real = Api.package

    def odd(self, d):
        package = real(self, d)
        files = package["manifest"]["files"]
        files[0]["size"] = "12"
        files.append({"path": "g", "size": "lots"})
        files.append({"path": "h", "size": None})
        package["total_bytes"] = None
        return package

    listed = Api.list_packages

    def no_totals(self, kind):
        return [{k: v for k, v in i.items() if k != "total_bytes"} for i in listed(self, kind)]

    monkeypatch.setattr(Api, "package", odd)
    monkeypatch.setattr(Api, "list_packages", no_totals)
    browser.signin("sam")
    check(browser, f"/data/{digest}")
