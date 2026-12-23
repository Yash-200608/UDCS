"""Console nodes pages, through the browser against the real in-process controller."""

from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

from udcs_shared.agent_api import PROTOCOL_VERSION
from udcs_shared.hardware import (
    CpuInfo,
    GpuInfo,
    HardwareInventory,
    IsolationCapability,
    MemoryInfo,
    OsInfo,
)

API = "/api/v1"
PASSWORD = "correct-horse-battery"


def _inventory(hostname: str, appcontainer: bool = False) -> dict:
    inv = HardwareInventory(
        agent_version="0.1.0",
        os=OsInfo(system="Windows", release="11", version="10.0.22631", hostname=hostname),
        cpu=CpuInfo(model="Intel Core i7", architecture="AMD64", logical_cores=20),
        memory=MemoryInfo(total_bytes=32 * 2**30),
        gpus=[
            GpuInfo(
                index=0,
                vendor="nvidia",
                name="NVIDIA GeForce RTX 3060",
                memory_total_bytes=12 * 2**30,
                compute_capability="8.6",
            )
        ],
        isolation=[IsolationCapability(name="appcontainer", available=True, verified=True)]
        if appcontainer
        else [],
    )
    return inv.model_dump(mode="json")


@pytest.fixture
def fleet(controller):
    """Enroll nodes straight at the controller API: fleet(hostname, lab=..., approved=...)."""
    direct = TestClient(controller, base_url="https://testserver")
    login = direct.post(f"{API}/auth/login", json={"username": "root", "password": PASSWORD})
    headers = {"Authorization": f"Bearer {login.json()['access_token']}"}

    creds: dict = {}

    def _enroll(hostname, lab="CS Lab B", approved=False, appcontainer=False) -> str:
        key = direct.post(
            f"{API}/admin/enrollment-keys",
            headers=headers,
            json={"lab": lab, "ttl_minutes": 60, "max_uses": 5, "auto_approve": approved},
        ).json()["key"]
        response = direct.post(
            f"{API}/agent/enroll",
            json={
                "enrollment_token": key,
                "protocol_version": PROTOCOL_VERSION,
                "inventory": _inventory(hostname, appcontainer),
            },
        )
        assert response.status_code == 201, response.text
        node_id = response.json()["node_id"]
        creds[node_id] = (
            response.json()["node_credential"],
            HardwareInventory.model_validate(_inventory(hostname, appcontainer)),
        )
        return node_id

    def _heartbeat(node_id, **telemetry) -> None:
        cred, inventory = creds[node_id]
        snapshot = {
            "collected_at": "2026-01-05T09:00:00Z",
            "cpu_percent": 30,
            "memory_total_bytes": 32 * 2**30,
            "memory_available_bytes": 16 * 2**30,
            "uptime_seconds": 1000,
            **telemetry,
        }
        response = direct.post(
            f"{API}/agent/heartbeat",
            headers={"Authorization": f"Bearer {cred}"},
            json={
                "protocol_version": PROTOCOL_VERSION,
                "telemetry": snapshot,
                "inventory_fingerprint": inventory.fingerprint(),
            },
        )
        assert response.status_code == 200, response.text

    _enroll.heartbeat = _heartbeat
    _enroll.state = lambda node_id: direct.get(
        f"{API}/admin/nodes/{node_id}", headers=headers
    ).json()
    _enroll.events = lambda: direct.get(
        f"{API}/admin/audit-events", headers=headers, params={"limit": 100}
    ).json()
    yield _enroll
    direct.close()


def _post(browser, url, page_url, **data):
    page = browser.get(page_url)
    assert page.status_code == 200, page.text
    return browser.post(url, data={"csrf": browser.csrf_from(page), **data})


def _report(hostname, **fields):
    body = {
        "generated_at": "2026-01-05T08:00:00Z",
        "hostname": hostname,
        "os_release": "11",
        "os_version": "10.0.22631",
        "build": 22631,
        "agent_version": "0.1.0",
        "runner": "NT AUTHORITY\\SYSTEM (service)",
        "appcontainer": True,
        "integrity_rid": 0x1000,
        "privileges": [],
        "coverage": {"filesystem": 10},
        "findings": [{"category": "pipe", "target": "epmapper", "access": "connect"}],
    }
    body.update(fields)
    return body


def test_nodes_pages_refuse_a_non_admin(browser):
    assert browser.signin("sam").status_code == 403
    assert browser.get("/nodes").status_code == 303


def test_nodes_empty_state(browser):
    browser.signin("root")
    page = browser.get("/nodes")
    assert page.status_code == 200 and "No nodes yet" in page.text


def test_nodes_list_filters_and_detail_render(browser, fleet):
    a = fleet("lab-b-01", lab="CS Lab B", approved=True)
    fleet("physics-01", lab="Physics", approved=False)
    browser.signin("root")
    page = browser.get("/nodes")
    assert page.status_code == 200
    assert "lab-b-01" in page.text and "physics-01" in page.text
    assert "NVIDIA GeForce RTX 3060" in page.text and "0 s ago" in page.text
    only_lab = browser.get("/nodes", params={"lab": "Physics"})
    assert "physics-01" in only_lab.text and "lab-b-01" not in only_lab.text
    only_active = browser.get("/nodes", params={"state": "active"})
    assert "lab-b-01" in only_active.text and "physics-01" not in only_active.text
    nothing = browser.get("/nodes", params={"lab": "Nowhere"})
    assert "No node matches this filter" in nothing.text
    detail = browser.get(f"/nodes/{a}")
    assert detail.status_code == 200
    assert "Intel Core i7" in detail.text and "32.0 GiB" in detail.text
    assert "never shown" in detail.text and "No exposure audit uploaded" in detail.text
    assert browser.get("/nodes/not-a-uuid").status_code == 404


def test_approve_changes_controller_state(browser, fleet):
    node = fleet("approve-me", approved=False)
    browser.signin("root")
    assert fleet.state(node)["admin_state"] == "pending"
    response = _post(browser, f"/nodes/{node}/approve", f"/nodes/{node}")
    assert response.status_code == 303 and response.headers["location"].endswith("?done=approved")
    assert fleet.state(node)["admin_state"] == "active"
    assert "Node approved." in browser.get(response.headers["location"]).text


def test_approve_twice_shows_the_controller_refusal(browser, fleet):
    node = fleet("approved-already", approved=True)
    browser.signin("root")
    response = _post(browser, f"/nodes/{node}/approve", f"/nodes/{node}")
    assert response.status_code == 409 and "Not done" in response.text


def test_state_change_to_maintenance_and_back(browser, fleet):
    node = fleet("maint", approved=True)
    browser.signin("root")
    r = _post(browser, f"/nodes/{node}/state", f"/nodes/{node}", admin_state="maintenance")
    assert r.status_code == 303
    assert fleet.state(node)["admin_state"] == "maintenance"
    overview = browser.get("/")
    assert "in maintenance" in overview.text
    r = _post(browser, f"/nodes/{node}/state", f"/nodes/{node}", admin_state="active")
    assert r.status_code == 303 and fleet.state(node)["admin_state"] == "active"
    bad = _post(browser, f"/nodes/{node}/state", f"/nodes/{node}", admin_state="revoked")
    assert bad.status_code == 422 and fleet.state(node)["admin_state"] == "active"


def test_revoke_needs_the_typed_node_name(browser, fleet):
    node = fleet("revoke-me", approved=True)
    name = fleet.state(node)["name"]
    browser.signin("root")
    before = len(fleet.events())
    wrong = _post(browser, f"/nodes/{node}/revoke", f"/nodes/{node}", confirm_name="nope")
    assert wrong.status_code == 422 and "type the node name" in wrong.text
    assert fleet.state(node)["admin_state"] == "active"
    assert len(fleet.events()) == before  # no controller call, so no audit event
    right = _post(browser, f"/nodes/{node}/revoke", f"/nodes/{node}", confirm_name=name)
    assert right.status_code == 303 and right.headers["location"].endswith("?done=revoked")
    assert fleet.state(node)["admin_state"] == "revoked"


def test_user_code_grant_refused_shows_controller_reason_then_grant_and_withdraw(browser, fleet):
    node = fleet("uc-node", approved=True, appcontainer=True)
    url = f"/nodes/{node}"
    browser.signin("root")
    refused = _post(browser, f"{url}/user-code", url, allowed="true", reason="lab image reviewed")
    assert refused.status_code == 409
    assert "no exposure audit" in refused.text  # the controller's own words
    assert fleet.state(node)["user_code_allowed"] is False

    short = _post(browser, f"{url}/user-code", url, allowed="true", reason="x")
    assert short.status_code == 422 and "reason" in short.text

    upload = _post(browser, f"{url}/exposure-audit", url, report=json.dumps(_report("uc-node")))
    assert upload.status_code == 303 and upload.headers["location"].endswith("?done=audit")
    listed = browser.get(url)
    assert "passed" in listed.text and "No exposure audit uploaded" not in listed.text

    granted = _post(browser, f"{url}/user-code", url, allowed="true", reason="lab image reviewed")
    assert granted.status_code == 303
    assert fleet.state(node)["user_code_allowed"] is True
    assert "bound to image 11|10.0.22631" in browser.get(url).text

    withdrawn = _post(browser, f"{url}/user-code", url, allowed="false", reason="image changed")
    assert withdrawn.status_code == 303
    assert fleet.state(node)["user_code_allowed"] is False


def test_audit_upload_rejections(browser, fleet):
    node = fleet("audit-node", approved=True, appcontainer=True)
    url = f"/nodes/{node}"
    browser.signin("root")
    not_json = _post(browser, f"{url}/exposure-audit", url, report="{nope")
    assert not_json.status_code == 422 and "not valid JSON" in not_json.text
    not_object = _post(browser, f"{url}/exposure-audit", url, report="[1]")
    assert not_object.status_code == 422
    wrong_host = _post(
        browser, f"{url}/exposure-audit", url, report=json.dumps(_report("elsewhere"))
    )
    assert wrong_host.status_code == 422 and "elsewhere" in wrong_host.text
    assert "elsewhere" in wrong_host.text.split("<textarea")[1]  # the paste is kept
    assert browser.get(url).text.count("No exposure audit uploaded") == 1


def test_node_names_are_escaped(browser, fleet):
    node = fleet("<script>alert(1)</script>", approved=True)
    browser.signin("root")
    for path in ("/nodes", f"/nodes/{node}", "/"):
        assert "<script>alert(1)</script>" not in browser.get(path).text


def test_node_id_is_validated_before_any_controller_call(browser, fleet):
    node = fleet("edge", approved=True)
    browser.signin("root")
    page = browser.get(f"/nodes/{node}")
    before = len(fleet.events())
    for bad in ("abc%3Fx=1", "..%2F..%2Fauth", "not-a-uuid", "%2e%2e"):
        for action in ("approve", "state", "revoke", "user-code", "exposure-audit"):
            r = browser.post(
                f"/nodes/{bad}/{action}",
                data={"csrf": browser.csrf_from(page), "admin_state": "maintenance"},
            )
            assert r.status_code == 404, (bad, action, r.status_code)
        assert browser.get(f"/nodes/{bad}").status_code == 404
    assert len(fleet.events()) == before
    assert fleet.state(node)["admin_state"] == "active"


def test_bad_node_id_makes_no_controller_request(browser, fleet, monkeypatch):
    from udcs_client.api import Api

    browser.signin("root")
    page = browser.get("/nodes")
    calls = []
    original = Api._call

    def spy(self, *args, **kwargs):
        calls.append(args)
        return original(self, *args, **kwargs)

    monkeypatch.setattr(Api, "_call", spy)
    r = browser.post("/nodes/abc%3Fx=1/approve", data={"csrf": browser.csrf_from(page)})
    assert r.status_code == 404
    assert not [c for c in calls if "abc" in str(c) or "approve" in str(c)]


def test_audit_paste_nested_too_deeply_is_a_validation_error(browser, fleet):
    node = fleet("deep", approved=True, appcontainer=True)
    url = f"/nodes/{node}"
    browser.signin("root")
    r = _post(browser, f"{url}/exposure-audit", url, report="[" * 5000)  # 15 KB once form-encoded
    assert r.status_code == 422 and "nested too deeply" in r.text
    huge = _post(browser, f"{url}/exposure-audit", url, report="[" * (16 * 1024))
    assert huge.status_code == 413  # 48 KB once form-encoded: the size message, not a 500


def test_audit_paste_depth_limit_does_not_depend_on_the_json_parser(browser, fleet):
    """Where the parser overflows differs by platform (5000 levels do on Windows, not on Linux)."""
    node = fleet("deeper", approved=True, appcontainer=True)
    url = f"/nodes/{node}"
    browser.signin("root")
    r = _post(browser, f"{url}/exposure-audit", url, report="[" * 100)
    assert r.status_code == 422 and "nested too deeply" in r.text
    quoted = json.dumps({"note": '\\"' + "[{" * 100})  # brackets inside a string are text
    r = _post(browser, f"{url}/exposure-audit", url, report=quoted)
    assert "nested too deeply" not in r.text


def test_audit_paste_over_16_kib_says_to_use_the_cli(browser, fleet):
    node = fleet("big", approved=True, appcontainer=True)
    url = f"/nodes/{node}"
    browser.signin("root")
    page = browser.get(url)
    assert "16 KiB" in page.text and "udcs admin audit-upload" in page.text
    r = _post(browser, f"{url}/exposure-audit", url, report='{"x": "' + "a" * 20000 + '"}')
    assert r.status_code == 413
    assert "over 16 KiB" in r.text and "udcs admin audit-upload" in r.text
    assert browser.get(url).text.count("No exposure audit uploaded") == 1


def test_nodes_list_filters_online_and_offline(browser, fleet, clock):
    on = fleet("on-box", approved=True)
    off = fleet("off-box", approved=True)
    fleet.heartbeat(off)
    clock.now = clock.now.replace(hour=11)  # two hours later: off-box missed its heartbeats
    fleet.heartbeat(on)
    browser.signin("root")
    online = browser.get("/nodes", params={"status": "online"})
    assert "on-box" in online.text and "off-box" not in online.text
    offline = browser.get("/nodes", params={"status": "offline"})
    assert "off-box" in offline.text and "on-box" not in offline.text


def _split(total, udcs):
    return {"total": total, "udcs": udcs, "non_udcs": total - udcs}


def test_node_detail_usage_is_as_last_reported_and_shows_all_resources(browser, fleet):
    node = fleet("usage-box", approved=True)
    fleet.heartbeat(
        node,
        usage={
            "cpu_percent": _split(40, 10),
            "memory_bytes": _split(8 * 2**30, 2**30),
            "disk_busy_percent": 55.5,
            "udcs_disk_bytes_per_second": 3 * 2**20,
            "gpus": [
                {
                    "adapter": "luid_0x0_0x1",
                    "utilization_percent": _split(70, 20),
                    "dedicated_memory_bytes": _split(6 * 2**30, 2 * 2**30),
                }
            ],
        },
    )
    browser.signin("root")
    text = browser.get(f"/nodes/{node}").text
    assert "As last reported: 0 s ago" in text
    assert "1.0 GiB UDCS of 8.0 GiB" in text
    assert "55.5% busy" in text and "3.0 MiB/s" in text
    assert "GPU luid_0x0_0x1" in text and "2.0 GiB UDCS of 6.0 GiB" in text
    assert "style=" not in text


def test_node_detail_draws_split_bars_or_says_not_reported(browser, fleet):
    quiet = fleet("quiet-box", approved=True)
    fleet.heartbeat(quiet)
    busy = fleet("bar-box", approved=True)
    fleet.heartbeat(
        busy, usage={"cpu_percent": _split(40, 10), "memory_bytes": _split(8 * 2**30, 2**30)}
    )
    browser.signin("root")
    text = browser.get(f"/nodes/{busy}").text
    assert 'role="img"' in text and 'class="split__udcs"' in text
    assert 'x="0" y="0" width="10.0"' in text  # 10% of the CPU is UDCS
    assert "Other: OS and apps" in text and "Not reported" not in text
    assert "Not reported" not in browser.get(f"/nodes/{quiet}").text  # no usage at all: no bars
