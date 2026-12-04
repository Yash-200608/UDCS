"""Console overview page."""

from __future__ import annotations

import re
import uuid
from datetime import UTC, datetime, timedelta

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


def _admin_headers(controller) -> dict:
    with TestClient(controller, base_url="https://testserver") as direct:
        login = direct.post(
            f"{API}/auth/login", json={"username": "root", "password": "correct-horse-battery"}
        )
        return {"Authorization": f"Bearer {login.json()['access_token']}"}


def _approved_node(controller, hostname: str, lab: str) -> str:
    node = _enroll_pending(controller, hostname, lab)
    with TestClient(controller, base_url="https://testserver") as direct:
        r = direct.post(f"{API}/admin/nodes/{node}/approve", headers=_admin_headers(controller))
        assert r.status_code == 200, r.text
    return node


def _insert_job(controller, *, state, name, node_id=None, finished_at=None, error=None) -> None:
    from sqlalchemy import select

    from udcs_controller.auth.models import User
    from udcs_controller.jobs.models import Job

    with controller.state.sessionmaker() as db:
        owner = db.scalars(select(User).where(User.username == "ada")).one()
        now = datetime(2026, 1, 5, 9, 0, tzinfo=UTC)
        db.add(
            Job(
                owner_id=owner.id,
                name=name,
                kind="cpu",
                total_units=10,
                memory_mb=256,
                state=state,
                created_at=now,
                updated_at=now,
                queued_at=now,
                node_id=uuid.UUID(node_id) if node_id else None,
                finished_at=finished_at,
                error=error,
            )
        )
        db.commit()


def test_overview_lists_only_failures_from_the_last_24_hours(browser, controller, clock):
    _insert_job(
        controller,
        state="failed",
        name="old-failure",
        finished_at=clock.now - timedelta(hours=30),
        error="boom-old",
    )
    _insert_job(
        controller,
        state="failed",
        name="recent-failure",
        finished_at=clock.now - timedelta(hours=23, minutes=50),
        error="boom-new",
    )
    browser.signin("root")
    page = browser.get("/")
    assert "recent-failure" in page.text and "boom-new" in page.text
    assert 'href="/jobs?state=failed"' in page.text
    assert "old-failure" not in page.text and "boom-old" not in page.text
    clock.now += timedelta(minutes=20)  # now 24 h 10 min since it failed
    again = browser.get("/")
    assert "recent-failure" not in again.text and "Nothing needs attention" in again.text


def test_overview_fleet_separates_maintenance_and_counts_jobs_by_lab(browser, controller):
    busy = _approved_node(controller, "busy-box", "Physics")
    held = _approved_node(controller, "held-box", "Physics")
    other = _approved_node(controller, "other-box", "Chem")
    with TestClient(controller, base_url="https://testserver") as direct:
        r = direct.post(
            f"{API}/admin/nodes/{held}/state",
            headers=_admin_headers(controller),
            json={"admin_state": "maintenance"},
        )
        assert r.status_code == 200, r.text
    _insert_job(controller, state="running", name="r1", node_id=busy)
    _insert_job(controller, state="assigned", name="a1", node_id=busy)
    _insert_job(controller, state="running", name="r2", node_id=other)
    _insert_job(controller, state="queued", name="q1")
    browser.signin("root")
    page = browser.get("/")
    assert '<th scope="col">Maintenance</th>' in page.text
    assert '<span class="num">1</span> maintenance' in page.text
    rows = {
        lab: re.findall(r'<td class="num">(\d+)</td>', row)
        for lab, row in re.findall(
            r'<th scope="row"><a [^>]*>([^<]+)</a></th>(.*?)</tr>', page.text, re.S
        )
    }
    # columns: online, offline, maintenance, pending, revoked, jobs running
    assert rows["Physics"][2] == "1" and rows["Physics"][5] == "2"
    assert rows["Chem"][2] == "0" and rows["Chem"][5] == "1"
    assert '<span class="num">3</span> running' in page.text
    assert '<span class="num">1</span> queued' in page.text


def test_overview_refreshes_every_15_seconds_from_a_fragment(browser, controller):
    _enroll_pending(controller, "frag-box", "Physics")
    browser.signin("root")
    page = browser.get("/")
    assert 'hx-get="/overview/live"' in page.text and 'hx-trigger="every 15s"' in page.text
    fragment = browser.get("/overview/live")
    assert fragment.status_code == 200
    assert "waiting for approval" in fragment.text
    assert "<html" not in fragment.text and "Needs attention" in fragment.text


def test_overview_fleet_map_tiles_are_named_links_by_lab(browser, controller):
    pending = _enroll_pending(controller, "map-box", "Physics")
    approved = _approved_node(controller, "ok-box", "Chem")
    browser.signin("root")
    page = browser.get("/")
    assert f'href="/nodes/{pending}"' in page.text and f'href="/nodes/{approved}"' in page.text
    tiles = re.findall(
        r'<a class="(tile [^"]*)" href="/nodes/([0-9a-f-]+)" aria-label="([^"]+)"', page.text
    )
    found = {node: (css, name) for css, node, name in tiles}
    assert "tile--pending" in found[pending][0] and found[pending][1].endswith(", pending")
    # approved, heartbeat as of enrollment (clock is fixed): online, fresh, so not hatched
    assert "tile--online" in found[approved][0] and "tile--stale" not in found[approved][0]
    assert found[approved][1].endswith(", online")
    assert 'aria-label="Fleet map: Physics"' in page.text and "style=" not in page.text
