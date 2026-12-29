"""Verified output downloads: a package job's outputs through the real controller."""

from __future__ import annotations

import hashlib
import os
import time
from types import SimpleNamespace
from urllib.parse import urlsplit

import anyio
import pytest
from fastapi.testclient import TestClient

from udcs_portal.routes.jobs import DOWNLOAD_DIR
from udcs_shared.agent_api import PROTOCOL_VERSION
from udcs_shared.hardware import (
    CpuInfo,
    HardwareInventory,
    IsolationCapability,
    MemoryInfo,
    OsInfo,
)
from udcs_shared.packages import (
    CHUNK_RAW_SIZE_HEADER,
    CHUNK_SHA256_HEADER,
    OutputManifest,
)

API = "/api/v1"
H4 = "Files match their recorded SHA-256 fingerprints."
CAVEAT = (
    "This proves you received exactly what the lab machine uploaded, "
    "not that the results are correct."
)
FILES = {
    "plots/p.svg": b"<svg>secret-plot-bytes</svg>",
    "result.csv": b"a,b\n1,2\n",
    "a&b.txt": b"q",
}


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def upload(http, data: bytes, prefix: str, extra: dict | None = None) -> None:
    start = http.post(
        f"{prefix}/uploads", json={"sha256": sha(data), "size": len(data), **(extra or {})}
    )
    assert start.status_code == 200, start.text
    uid = start.json()["upload_id"]
    if uid is None:
        return
    if data:
        put = http.put(
            f"{prefix}/uploads/{uid}",
            params={"offset": 0},
            content=data,
            headers={CHUNK_SHA256_HEADER: sha(data), CHUNK_RAW_SIZE_HEADER: str(len(data))},
        )
        assert put.status_code == 200, put.text
    assert http.post(f"{prefix}/uploads/{uid}/complete").status_code == 200


class PackageNode:
    """A lab machine that takes a package job and reports outputs (it executes nothing)."""

    def __init__(self, app, h, now) -> None:
        admin = h.api_client(app, "admin")
        key = admin.post(
            "/admin/enrollment-keys",
            json={"lab": "L", "ttl_minutes": 60, "max_uses": 1, "auto_approve": True, "note": "t"},
        )
        inventory = HardwareInventory(
            agent_version="0.1.0",
            os=OsInfo(system="Windows", release="11", version="10.0.22631", hostname="sim"),
            cpu=CpuInfo(
                model="x",
                architecture="AMD64",
                physical_cores=4,
                logical_cores=8,
                max_frequency_mhz=3000.0,
            ),
            memory=MemoryInfo(total_bytes=16 * 2**30),
            network_interfaces=[],
            gpus=[],
            isolation=[IsolationCapability(name="appcontainer", available=True, verified=True)],
        )
        self.http = TestClient(app, base_url="https://controller.test" + API)
        enrolled = self.http.post(
            "/agent/enroll",
            json={
                "enrollment_token": key.json()["key"],
                "protocol_version": PROTOCOL_VERSION,
                "inventory": inventory.model_dump(mode="json"),
            },
        ).json()
        self.http.headers["Authorization"] = f"Bearer {enrolled['node_credential']}"
        node_id = enrolled["node_id"]
        report = {
            "generated_at": now.isoformat(),
            "hostname": "sim",
            "os_release": "11",
            "os_version": "10.0.22631",
            "build": 1,
            "agent_version": "test",
            "runner": "NT AUTHORITY\\SYSTEM (synthetic test report)",
            "appcontainer": True,
            "integrity_rid": 4096,
            "privileges": ["SeChangeNotifyPrivilege"],
        }
        audit = admin.post(f"/admin/nodes/{node_id}/exposure-audits", json=report)
        assert audit.status_code == 201, audit.text
        allowed = admin.post(
            f"/admin/nodes/{node_id}/user-code", json={"allowed": True, "reason": "test node"}
        )
        assert allowed.status_code == 200, allowed.text

    def sync(self, reports: list[dict], *, accept: bool) -> dict:
        body = {
            "protocol_version": PROTOCOL_VERSION,
            "reports": reports,
            "capacity": {
                "accept": accept,
                "slots": 1 if accept else 0,
                "kinds": ["cpu"] if accept else [],
                "memory_available_mb": 4096,
                "user_code": True,
                "python": "3.12",
                "platform": "win_amd64",
            },
        }
        response = self.http.post("/agent/jobs/sync", json=body)
        assert response.status_code == 200, response.text
        return response.json()

    def run(self, files: dict[str, bytes]) -> dict:
        [assignment] = self.sync([], accept=True)["assignments"]
        job_id, attempt = assignment["job_id"], assignment["attempt"]
        for data in files.values():
            upload(self.http, data, "/agent/blobs", {"job_id": job_id, "attempt": attempt})
        manifest = {
            "attempt": attempt,
            "files": [
                {"path": p, "sha256": sha(d), "size": len(d)} for p, d in sorted(files.items())
            ],
        }
        assert self.http.put(f"/agent/jobs/{job_id}/outputs", json=manifest).status_code == 204
        report = {
            "job_id": job_id,
            "attempt": attempt,
            "state": "completed",
            "units_done": 0,
            "package_result": {
                "exit_code": 0,
                "outputs_sha256": OutputManifest.model_validate(manifest).digest(),
                "files": len(files),
                "bytes": sum(len(d) for d in files.values()),
            },
        }
        self.sync([report], accept=False)
        return {"id": job_id, "manifest": manifest}


@pytest.fixture
def pkg_job(controller, h, clock):
    """A succeeded package job owned by ada, with FILES as outputs."""
    controller.state.settings = controller.state.settings.model_copy(
        update={"user_code_enabled": True}
    )
    ada = h.api_client(controller, "ada")
    main = b"print(1)\n"
    upload(ada, main, "/blobs")
    body = {
        "schema_version": 1,
        "kind": "package",
        "name": "demo",
        "version": "1.0",
        "files": [{"path": "main.py", "sha256": sha(main), "size": len(main)}],
        "entry": {"script": "main.py"},
    }
    digest = ada.post("/packages", json=body).json()["digest"]
    made = ada.post(
        "/jobs", json={"name": "pkg", "kind": "cpu", "total_units": 1, "package": digest}
    )
    assert made.status_code == 201, made.text
    return PackageNode(controller, h, clock()).run(FILES)


def blob_file(controller, data: bytes):
    return controller.state.blob_store.path(sha(data))


def tmp_leftovers(portal_settings):
    root = portal_settings.tmp_dir / "downloads"
    return list(root.glob("*")) if root.exists() else []


def index_of(path: str) -> int:
    return sorted(FILES).index(path)


def test_listing_shows_files_with_h4_wording(browser, pkg_job):
    browser.signin()
    page = browser.get(f"/jobs/{pkg_job['id']}/outputs")
    assert page.status_code == 200
    assert H4 in page.text and CAVEAT in page.text and "<details" in page.text
    assert "plots/p.svg" in page.text and "result.csv" in page.text
    assert "a&amp;b.txt" in page.text and ">a&b.txt<" not in page.text  # path escaped
    digest = sha(FILES["result.csv"])
    assert f'title="{digest}"' in page.text and f">{digest[:12]}<" in page.text
    detail = browser.get(f"/jobs/{pkg_job['id']}")
    assert H4 in detail.text and "/outputs/0" in detail.text


def test_a_poll_that_sees_the_job_finish_links_to_its_files(browser, pkg_job):
    """The files are listed by the full page only, so the live region needs a link."""
    browser.signin()
    link = f'href="/jobs/{pkg_job["id"]}/outputs"'
    headers = {"X-UDCS-Poll": "1"}
    assert link in browser.get(f"/jobs/{pkg_job['id']}/partials/journey", headers=headers).text
    assert link not in browser.get(f"/jobs/{pkg_job['id']}").text


def test_download_returns_the_exact_bytes_with_safe_headers(browser, pkg_job, portal_settings):
    browser.signin()
    path = "plots/p.svg"
    response = browser.get(f"/jobs/{pkg_job['id']}/outputs/{index_of(path)}")
    assert response.status_code == 200
    assert response.content == FILES[path]
    assert response.headers["content-type"] == "application/octet-stream"
    assert response.headers["content-disposition"] == "attachment; filename*=UTF-8''p.svg"
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["cache-control"] == "no-store"
    assert tmp_leftovers(portal_settings) == []  # the temp file is gone after sending


def test_filename_is_the_quoted_basename(browser, pkg_job):
    browser.signin()
    response = browser.get(f"/jobs/{pkg_job['id']}/outputs/{index_of('a&b.txt')}")
    assert response.headers["content-disposition"] == "attachment; filename*=UTF-8''a%26b.txt"


def test_tampered_blob_sends_no_bytes(browser, controller, pkg_job, portal_settings):
    data = FILES["result.csv"]
    blob_file(controller, data).write_bytes(b"X" * len(data))  # same size, wrong content
    browser.signin()
    response = browser.get(f"/jobs/{pkg_job['id']}/outputs/{index_of('result.csv')}")
    assert response.status_code >= 400
    assert b"X" * len(data) not in response.content and data not in response.content
    assert "text/html" in response.headers["content-type"]
    assert "content-disposition" not in response.headers
    assert tmp_leftovers(portal_settings) == []


@pytest.mark.parametrize("wrong", [b"short", b"much longer than the recorded size ......"])
def test_wrong_size_sends_no_bytes(browser, controller, pkg_job, portal_settings, wrong):
    blob_file(controller, FILES["result.csv"]).write_bytes(wrong)
    browser.signin()
    response = browser.get(f"/jobs/{pkg_job['id']}/outputs/{index_of('result.csv')}")
    assert response.status_code >= 400
    assert wrong not in response.content
    assert tmp_leftovers(portal_settings) == []


@pytest.mark.parametrize("index", ["3", "99", "-1", "abc", "1.5", "99999999999"])
def test_bad_index_is_404(browser, pkg_job, index):
    browser.signin()
    assert browser.get(f"/jobs/{pkg_job['id']}/outputs/{index}").status_code == 404


def test_non_uuid_is_404(browser):
    browser.signin()
    assert browser.get("/jobs/nope/outputs").status_code == 404
    assert browser.get("/jobs/nope/outputs/0").status_code == 404


def test_another_users_job_is_404(browser, pkg_job):
    browser.signin("sam")
    assert browser.get(f"/jobs/{pkg_job['id']}/outputs").status_code == 404
    assert browser.get(f"/jobs/{pkg_job['id']}/outputs/0").status_code == 404


def test_catalog_job_has_no_downloads(browser, controller, h):
    job = h.submit_job(controller, "ada", "plain")
    browser.signin()
    assert H4 not in browser.get(f"/jobs/{job['id']}/outputs").text
    assert browser.get(f"/jobs/{job['id']}/outputs/0").status_code == 409


def test_busy_downloads_get_503(browser, pkg_job):
    browser.signin()
    slots = browser.client.app.state.__dict__.get("download_slots")
    assert slots is None
    first = browser.get(f"/jobs/{pkg_job['id']}/outputs/0")  # creates the semaphore
    assert first.status_code == 200
    held = []
    slots = browser.client.app.state.download_slots
    while slots.acquire(blocking=False):
        held.append(1)
    try:
        assert browser.get(f"/jobs/{pkg_job['id']}/outputs/0").status_code == 503
    finally:
        for _ in held:
            slots.release()


def slots_of(browser):
    return browser.client.app.state.download_slots


def assert_idle(browser, portal_settings):
    slots = slots_of(browser)
    assert slots._value == browser.client.app.state.settings.max_concurrent_transfers
    assert tmp_leftovers(portal_settings) == []


@pytest.mark.parametrize("range_value", ["bytes=999999-", "items=0-1", "bytes=0-1", "bytes=x-"])
def test_range_is_ignored_and_nothing_leaks(browser, pkg_job, portal_settings, range_value):
    browser.signin()
    path = "plots/p.svg"
    url = f"/jobs/{pkg_job['id']}/outputs/{index_of(path)}"
    for _ in range(5):  # more than the semaphore holds
        response = browser.get(url, headers={"Range": range_value, "If-Range": "x"})
        assert response.status_code == 200
        assert response.content == FILES[path]
        assert response.headers["accept-ranges"] == "none"
        assert response.headers["content-length"] == str(len(FILES[path]))
        assert_idle(browser, portal_settings)
    assert browser.get(url).status_code == 200


def test_client_disconnect_mid_stream_releases_slot_and_file(browser, pkg_job, portal_settings):
    browser.signin()
    app = browser.client.app
    url = f"/jobs/{pkg_job['id']}/outputs/{index_of('result.csv')}"
    cookies = "; ".join(f"{c.name}={c.value}" for c in browser.client.cookies.jar)
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "GET",
        "scheme": "https",
        "path": urlsplit(url).path,
        "raw_path": url.encode(),
        "query_string": b"",
        "root_path": "",
        "headers": [
            (b"host", urlsplit(browser.origin).netloc.encode()),
            (b"cookie", cookies.encode()),
        ],
        "client": ("127.0.0.1", 1),
        "server": ("portal.test", 443),
    }
    sent = []

    async def receive():
        await anyio.sleep_forever()

    async def send(message):
        sent.append(message)
        if message["type"] == "http.response.body":
            raise OSError("client went away")

    async def drive():
        try:
            await app(scope, receive, send)
        except OSError:
            pass

    anyio.run(drive)
    assert any(m["type"] == "http.response.start" and m["status"] == 200 for m in sent), sent
    for _ in range(50):
        if not tmp_leftovers(portal_settings):
            break
        time.sleep(0.05)
    assert_idle(browser, portal_settings)


def test_stale_parts_are_swept_new_ones_kept(browser, portal_settings):
    app = browser.client.app
    root = portal_settings.tmp_dir / DOWNLOAD_DIR
    root.mkdir(parents=True, exist_ok=True)
    old, new = root / "old.part", root / "new.part"
    now = app.state.clock()
    for f, age in ((old, 7200), (new, 60)):
        f.write_bytes(b"x")
        os.utime(f, (now.timestamp() - age, now.timestamp() - age))
    for hook in app.state.sweep_hooks:
        hook(app, now)
    assert not old.exists() and new.exists()


def test_bidi_characters_are_removed_from_the_table(browser, controller, h, clock):
    # Rows come from the manifest, so exercise the view model directly.
    from udcs_portal.routes.jobs import _outputs_view

    item = SimpleNamespace(path="dir/evil‮gpj.exe", size=3, sha256="a" * 64)
    manifest = SimpleNamespace(files=[item])
    fake_api = SimpleNamespace(outputs=lambda _job_id: manifest)

    view = _outputs_view(fake_api, "id")  # type: ignore[arg-type]
    assert view is not None
    assert view["rows"][0]["path"] == "dir/evilgpj.exe"
