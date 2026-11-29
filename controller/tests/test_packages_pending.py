"""G2: the administrator's list of environments and datasets awaiting approval."""

from __future__ import annotations

import base64
import hashlib
import json

from udcs_controller.auth.permissions import Role
from udcs_shared.packages import CHUNK_ENCODING_HEADER, CHUNK_RAW_SIZE_HEADER, CHUNK_SHA256_HEADER

API = "/api/v1"
PENDING = f"{API}/admin/packages"


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _upload(client, headers, data: bytes) -> None:
    start = client.post(
        f"{API}/blobs/uploads", headers=headers, json={"sha256": sha(data), "size": len(data)}
    )
    assert start.status_code == 200, start.text
    upload_id = start.json()["upload_id"]
    if upload_id is None:
        return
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


def _register(client, headers, kind: str, name: str, version: str = "1") -> str:
    """Register (not approve) a manifest of the given kind; returns its digest."""
    payload = f"{kind}{name}{version}".encode()
    _upload(client, headers, payload)
    path = "main.py" if kind == "package" else "x.txt"
    body = {
        "schema_version": 1,
        "kind": kind,
        "name": name,
        "version": version,
        "files": [{"path": path, "sha256": sha(payload), "size": len(payload)}],
    }
    if kind == "environment":
        body |= {
            "python": "3.12",
            "platform": "win_amd64",
            "lock": [{"name": "numpy", "version": "2.1.3"}],
        }
    if kind == "package":
        body["entry"] = {"script": "main.py"}
    response = client.post(f"{API}/packages", headers=headers, json=body)
    assert response.status_code == 201, response.text
    return response.json()["digest"]


def _pending(client, headers, **params):
    return client.get(PENDING, headers=headers, params={"state": "pending", **params})


def test_pending_lists_unapproved_environments_and_datasets_only(
    client, admin_headers, student_headers
):
    approved = _register(client, student_headers, "environment", "sci", "1")
    env = _register(client, student_headers, "environment", "sci", "2")
    data = _register(client, student_headers, "dataset", "mnist")
    user_pkg = _register(client, student_headers, "package", "mine")
    approve = client.post(f"{API}/admin/packages/{approved}/approve", headers=admin_headers)
    assert approve.status_code == 200

    body = _pending(client, admin_headers).json()
    assert {i["digest"] for i in body["items"]} == {env, data}
    assert approved not in json.dumps(body) and user_pkg not in json.dumps(body)
    assert body["next_cursor"] is None
    item = next(i for i in body["items"] if i["digest"] == env)
    assert item == {
        "digest": env,
        "kind": "environment",
        "name": "sci",
        "version": "2",
        "owner_username": "student1",
        "created_at": item["created_at"],
        "total_bytes": item["total_bytes"],
        "file_count": 1,
    }
    assert item["created_at"].startswith("2026-01-05T09:00:00")


def test_pending_requires_manage_jobs(client, make_user, login, student_headers):
    make_user("res1", Role.RESEARCHER)
    assert _pending(client, student_headers).status_code == 403
    assert _pending(client, login("res1")).status_code == 403
    assert client.get(PENDING, params={"state": "pending"}).status_code == 401


def test_pending_query_validation(client, admin_headers):
    assert client.get(PENDING, headers=admin_headers).status_code == 422  # state is required
    assert _pending(client, admin_headers, state="approved").status_code == 422
    assert _pending(client, admin_headers, kind="package").status_code == 422
    assert _pending(client, admin_headers, limit=0).status_code == 422
    assert _pending(client, admin_headers, limit=201).status_code == 422


def test_pending_kind_filter(client, admin_headers, student_headers):
    env = _register(client, student_headers, "environment", "sci")
    data = _register(client, student_headers, "dataset", "mnist")
    envs = _pending(client, admin_headers, kind="environment").json()["items"]
    sets = _pending(client, admin_headers, kind="dataset").json()["items"]
    assert [i["digest"] for i in envs] == [env]
    assert [i["digest"] for i in sets] == [data]


def test_pending_paging_under_equal_created_at(client, admin_headers, student_headers):
    # The clock is frozen, so every package shares one created_at: the digest tie-break
    # alone must keep pages free of gaps and duplicates.
    digests = {_register(client, student_headers, "dataset", f"d{n}") for n in range(7)}
    assert len(digests) == 7
    seen: list[str] = []
    cursor = None
    pages = 0
    while True:
        params = {"limit": 3}
        if cursor:
            params["before"] = cursor
        body = _pending(client, admin_headers, **params).json()
        pages += 1
        seen += [i["digest"] for i in body["items"]]
        cursor = body["next_cursor"]
        if cursor is None:
            break
        assert len(body["items"]) == 3
    assert pages == 3
    assert len(seen) == len(set(seen)) == 7 and set(seen) == digests
    assert seen == sorted(seen, reverse=True)  # created_at desc, digest desc


def test_pending_paging_exact_multiple_has_no_trailing_cursor(
    client, admin_headers, student_headers
):
    for n in range(4):
        _register(client, student_headers, "dataset", f"d{n}")
    first = _pending(client, admin_headers, limit=2).json()
    second = _pending(client, admin_headers, limit=2, before=first["next_cursor"]).json()
    assert len(second["items"]) == 2 and second["next_cursor"] is None


def test_pending_paging_orders_newest_first(client, admin_headers, student_headers, clock):
    old = _register(client, student_headers, "dataset", "old")
    clock.advance(seconds=5)
    new = _register(client, student_headers, "dataset", "new")
    page = _pending(client, admin_headers, limit=1).json()
    assert [i["digest"] for i in page["items"]] == [new]
    rest = _pending(client, admin_headers, limit=1, before=page["next_cursor"]).json()
    assert [i["digest"] for i in rest["items"]] == [old] and rest["next_cursor"] is None


def test_pending_invalid_cursor_is_422(client, admin_headers, student_headers):
    _register(client, student_headers, "dataset", "d")
    uuid_cursor = (
        base64.urlsafe_b64encode(
            json.dumps({"t": "2026-01-05T09:00:00+00:00", "id": "a" * 32}).encode()
        )
        .decode()
        .rstrip("=")
    )
    extreme = [
        base64.urlsafe_b64encode(json.dumps({"t": t, "id": "d", "k": "s"}).encode())
        .decode()
        .rstrip("=")
        for t in ("0001-01-01T00:00:00+14:00", "9999-12-31T23:59:59-14:00")  # OverflowError
    ]
    for bad in ("not-a-cursor", "!!!", uuid_cursor, *extreme):  # the other kind too
        response = _pending(client, admin_headers, before=bad)
        assert response.status_code == 422, bad
        assert response.json() == {"detail": "invalid cursor"}


def test_user_packages_never_appear(client, admin_headers, student_headers):
    _register(client, student_headers, "package", "mine")
    assert _pending(client, admin_headers).json() == {"items": [], "next_cursor": None}
    for kind in ("environment", "dataset"):
        assert _pending(client, admin_headers, kind=kind).json()["items"] == []


def test_approving_removes_from_pending(client, admin_headers, student_headers):
    env = _register(client, student_headers, "environment", "sci")
    assert [i["digest"] for i in _pending(client, admin_headers).json()["items"]] == [env]
    approve = client.post(f"{API}/admin/packages/{env}/approve", headers=admin_headers)
    assert approve.status_code == 200
    assert _pending(client, admin_headers).json()["items"] == []


def test_pending_exposes_no_manifest_files_or_lock(client, admin_headers, student_headers):
    _register(client, student_headers, "environment", "sci")
    response = _pending(client, admin_headers)
    item = response.json()["items"][0]
    assert set(item) == {
        "digest",
        "kind",
        "name",
        "version",
        "owner_username",
        "created_at",
        "total_bytes",
        "file_count",
    }
    assert "numpy" not in response.text and "x.txt" not in response.text
    assert sha(b"environmentsci1") not in response.text


def test_pending_response_is_typed_in_openapi(client):
    schema = client.get("/openapi.json").json()
    op = schema["paths"][f"{API}/admin/packages"]["get"]
    ref = op["responses"]["200"]["content"]["application/json"]["schema"]["$ref"]
    assert ref.endswith("/PendingPackagesPage")
    assert set(schema["components"]["schemas"]["PendingPackageOut"]["properties"]) >= {
        "digest",
        "owner_username",
        "file_count",
    }
