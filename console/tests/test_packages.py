"""/packages: pending environments and datasets, detail view and approve (W4)."""

from __future__ import annotations

import hashlib

import pytest
from fastapi.testclient import TestClient

from udcs_shared.packages import CHUNK_ENCODING_HEADER, CHUNK_RAW_SIZE_HEADER, CHUNK_SHA256_HEADER

API = "/api/v1"
PASSWORD = "correct-horse-battery"


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@pytest.fixture
def register(controller):
    """Register (not approve) an environment or dataset at the controller as `ada`."""
    with TestClient(controller, base_url="https://controller.test") as client:
        token = client.post(
            f"{API}/auth/login", json={"username": "ada", "password": PASSWORD}
        ).json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}

        def _register(kind: str, name: str, version: str = "1") -> str:
            data = f"{kind}{name}{version}".encode()
            start = client.post(
                f"{API}/blobs/uploads",
                headers=headers,
                json={"sha256": sha(data), "size": len(data)},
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
                        CHUNK_SHA256_HEADER: sha(data),
                        CHUNK_ENCODING_HEADER: "identity",
                        CHUNK_RAW_SIZE_HEADER: str(len(data)),
                    },
                )
                assert put.status_code == 200, put.text
                done = client.post(f"{API}/blobs/uploads/{upload_id}/complete", headers=headers)
                assert done.status_code == 200, done.text
            body = {
                "schema_version": 1,
                "kind": kind,
                "name": name,
                "version": version,
                "files": [{"path": "x.txt", "sha256": sha(data), "size": len(data)}],
            }
            if kind == "environment":
                body |= {
                    "python": "3.12",
                    "platform": "win_amd64",
                    "lock": [{"name": "numpy", "version": "2.1.3"}],
                }
            response = client.post(f"{API}/packages", headers=headers, json=body)
            assert response.status_code == 201, response.text
            return response.json()["digest"]

        yield _register


def test_empty_then_pending_listing_and_detail(browser, register):
    browser.signin("root")
    assert "Nothing is waiting for approval" in browser.get("/packages").text
    env = register("environment", "sci")
    ds = register("dataset", "images")
    page = browser.get("/packages")
    assert page.status_code == 200
    assert "sci" in page.text
    assert "images" in page.text and "ada" in page.text
    only = browser.get("/packages?kind=dataset")
    assert "images" in only.text and "sci" not in only.text
    detail = browser.get(f"/packages/{env}")
    assert detail.status_code == 200
    assert "numpy" in detail.text and "x.txt" in detail.text and "pending approval" in detail.text
    assert ds not in detail.text


def test_approve_a_pending_package(browser, register, controller):
    digest = register("environment", "sci")
    browser.signin("root")
    page = browser.get("/packages")
    response = browser.post(f"/packages/{digest}/approve", data={"csrf": browser.csrf_from(page)})
    assert response.status_code == 303
    assert "Nothing is waiting for approval" in browser.get("/packages").text
    assert "approved" in browser.get(f"/packages/{digest}").text
    assert "pending approval" not in browser.get(f"/packages/{digest}").text


def test_unknown_package_is_a_not_found_page(browser):
    browser.signin("root")
    response = browser.get(f"/packages/{'0' * 64}")
    assert response.status_code == 404


def test_bad_digest_is_a_not_found_page_without_a_controller_call(browser, monkeypatch):
    from udcs_console import admin_api

    browser.signin("root")

    def boom(*args, **kwargs):
        raise AssertionError("the controller must not be called")

    monkeypatch.setattr(admin_api, "get", boom)
    for bad in ("abc%3Fx=1", "ABCDEF", "0" * 63):
        assert browser.get(f"/packages/{bad}").status_code == 404
