"""Console overview page."""

from __future__ import annotations

from fastapi.testclient import TestClient

from udcs_shared.agent_api import PROTOCOL_VERSION
from udcs_shared.hardware import CpuInfo, HardwareInventory, MemoryInfo, OsInfo

API = "/api/v1"


def _enroll_pending(controller, hostname: str, lab: str) -> str:
    direct = TestClient(controller, base_url="https://testserver")
    login = direct.post(
        f"{API}/auth/login", json={"username": "root", "password": "correct-horse-battery"}
    )
    headers = {"Authorization": f"Bearer {login.json()['access_token']}"}
    key = direct.post(
        f"{API}/admin/enrollment-keys",
        headers=headers,
        json={"lab": lab, "ttl_minutes": 60, "max_uses": 2, "auto_approve": False},
    ).json()["key"]
    inventory = HardwareInventory(
        agent_version="0.1.0",
        os=OsInfo(system="Windows", release="11", version="10.0.22631", hostname=hostname),
        cpu=CpuInfo(model="Intel Core i7", architecture="AMD64", logical_cores=8),
        memory=MemoryInfo(total_bytes=16 * 2**30),
    )
    response = direct.post(
        f"{API}/agent/enroll",
        json={
            "enrollment_token": key,
            "protocol_version": PROTOCOL_VERSION,
            "inventory": inventory.model_dump(mode="json"),
        },
    )
    direct.close()
    assert response.status_code == 201, response.text
    return response.json()["node_id"]


def test_overview_refuses_a_non_admin(browser):
    assert browser.signin("ada").status_code == 403
    assert browser.get("/").status_code == 303


def test_overview_empty_fleet_is_honest(browser):
    browser.signin("root")
    page = browser.get("/")
    assert page.status_code == 200
    assert "No nodes yet" in page.text
    assert "Nothing needs attention" in page.text
    assert "0</span> running" in page.text


def test_overview_shows_attention_fleet_and_recent_events(browser, controller):
    node = _enroll_pending(controller, "pending-box", "Physics")
    browser.signin("root")
    page = browser.get("/")
    assert page.status_code == 200
    assert "waiting for approval" in page.text
    assert f'href="/nodes/{node}"' in page.text
    assert "Physics" in page.text and "enrollment_key.created" in page.text
