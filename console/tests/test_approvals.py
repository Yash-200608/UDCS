"""/approvals: pending nodes and packages in one queue (W4)."""

from __future__ import annotations

import hashlib

import pytest
from fastapi.testclient import TestClient

from udcs_shared.agent_api import PROTOCOL_VERSION
from udcs_shared.hardware import (
    CpuInfo,
    HardwareInventory,
    MemoryInfo,
    NetworkInterfaceInfo,
    OsInfo,
)
from udcs_shared.packages import CHUNK_ENCODING_HEADER, CHUNK_RAW_SIZE_HEADER, CHUNK_SHA256_HEADER

API = "/api/v1"
PASSWORD = "correct-horse-battery"


def _inventory() -> dict:
    return HardwareInventory(
        isolation=[],
        agent_version="0.1.0",
        os=OsInfo(system="Windows", release="11", version="10.0.22631", hostname="lab-q-01"),
        cpu=CpuInfo(
            model="Intel Core i7-12700",
            architecture="AMD64",
            physical_cores=12,
            logical_cores=20,
            max_frequency_mhz=2100.0,
        ),
        memory=MemoryInfo(total_bytes=32 * 2**30),
        network_interfaces=[
            NetworkInterfaceInfo(
                name="Ethernet", is_up=True, speed_mbps=1000, ipv4_addresses=["10.20.30.40"]
            )
        ],
        gpus=[],
    ).model_dump(mode="json")


@pytest.fixture
def direct(controller):
    with TestClient(controller, base_url="https://controller.test") as client:
        yield client


def _login(client, username):
    token = client.post(
        f"{API}/auth/login", json={"username": username, "password": PASSWORD}
    ).json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


def _pending_node(client) -> str:
    admin = _login(client, "root")
    key = client.post(
        f"{API}/admin/enrollment-keys",
        headers=admin,
        json={"lab": "Lab Q", "ttl_minutes": 60, "max_uses": 1, "auto_approve": False, "note": "t"},
    )
    assert key.status_code == 201, key.text
    enrolled = client.post(
        f"{API}/agent/enroll",
        json={
            "enrollment_token": key.json()["key"],
            "protocol_version": PROTOCOL_VERSION,
            "inventory": _inventory(),
        },
    )
    assert enrolled.status_code == 201, enrolled.text
    nodes = client.get(f"{API}/admin/nodes", headers=admin).json()
    assert [n["admin_state"] for n in nodes] == ["pending"]
    return nodes[0]["id"]


def _pending_dataset(client) -> str:
    headers = _login(client, "ada")
    data = b"dataset-bytes"
    digest = hashlib.sha256(data).hexdigest()
    start = client.post(
        f"{API}/blobs/uploads", headers=headers, json={"sha256": digest, "size": len(data)}
    )
    assert start.status_code == 200, start.text
    upload_id = start.json()["upload_id"]
    if upload_id is not None:
        put = client.put(
            f"{API}/blobs/uploads/{upload_id}",
            params={"offset": 0},
            content=data,
            headers={
                **headers,
                CHUNK_SHA256_HEADER: digest,
                CHUNK_ENCODING_HEADER: "identity",
                CHUNK_RAW_SIZE_HEADER: str(len(data)),
            },
        )
        assert put.status_code == 200, put.text
        assert (
            client.post(f"{API}/blobs/uploads/{upload_id}/complete", headers=headers).status_code
            == 200
        )
    body = {
        "schema_version": 1,
        "kind": "dataset",
        "name": "faces",
        "version": "1",
        "files": [{"path": "x.txt", "sha256": digest, "size": len(data)}],
    }
    response = client.post(f"{API}/packages", headers=headers, json=body)
    assert response.status_code == 201, response.text
    return response.json()["digest"]


def test_empty_queue_says_so(browser):
    browser.signin("root")
    page = browser.get("/approvals")
    assert page.status_code == 200
    assert "No nodes are waiting" in page.text and "No packages are waiting" in page.text


def test_approve_a_pending_node(browser, direct):
    node_id = _pending_node(direct)
    browser.signin("root")
    page = browser.get("/approvals")
    assert "Lab Q" in page.text and f"/nodes/{node_id}" in page.text
    response = browser.post(
        f"/approvals/nodes/{node_id}/approve", data={"csrf": browser.csrf_from(page)}
    )
    assert response.status_code == 303
    assert "No nodes are waiting" in browser.get("/approvals").text
    node = direct.get(f"{API}/admin/nodes/{node_id}", headers=_login(direct, "root")).json()
    assert node["admin_state"] == "active"


def test_approve_a_pending_package_from_the_queue(browser, direct):
    digest = _pending_dataset(direct)
    browser.signin("root")
    page = browser.get("/approvals")
    assert "faces" in page.text and f"/packages/{digest}" in page.text
    response = browser.post(
        f"/approvals/packages/{digest}/approve", data={"csrf": browser.csrf_from(page)}
    )
    assert response.status_code == 303
    assert "No packages are waiting" in browser.get("/approvals").text
