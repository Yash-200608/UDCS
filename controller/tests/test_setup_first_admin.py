"""First-admin setup endpoints: loopback TCP peer only, while a setup-code hash file exists
and no user exists (docs/superpowers/specs/2026-12-04-udcs-server-msi-design.md)."""

from __future__ import annotations

import hashlib
from collections.abc import Iterator

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select, text

from udcs_controller.audit.models import AuditEvent
from udcs_controller.auth.models import User
from udcs_controller.config import Settings
from udcs_controller.database.migrate import upgrade_to_head
from udcs_controller.database.session import make_sessionmaker
from udcs_controller.main import create_app

API = "/api/v1"
CODE = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
BODY = {
    "code": CODE,
    "username": "itadmin",
    "display_name": "IT Admin",
    "password": "a-long-enough-password",
}


@pytest.fixture
def setup_files(tmp_path):
    hash_file = tmp_path / "setup-code.sha256"
    code_file = tmp_path / "setup-code.txt"
    hash_file.write_text(hashlib.sha256(CODE.encode()).hexdigest(), encoding="ascii")
    code_file.write_text(CODE, encoding="ascii")
    return hash_file, code_file


@pytest.fixture
def setup_settings(settings: Settings, setup_files) -> Settings:
    hash_file, code_file = setup_files
    return settings.model_copy(
        update={"setup_hash_file": str(hash_file), "setup_code_file": str(code_file)}
    )


def _client(settings: Settings, host: str) -> Iterator[TestClient]:
    app = create_app(settings)
    engine = app.state.engine
    if engine.dialect.name == "postgresql":  # CI: fresh schema per test
        with engine.begin() as connection:
            connection.execute(text("DROP SCHEMA public CASCADE"))
            connection.execute(text("CREATE SCHEMA public"))
    upgrade_to_head(engine)
    with TestClient(app, client=(host, 50000)) as c:
        yield c
    engine.dispose()


@pytest.fixture
def local(setup_settings) -> Iterator[TestClient]:
    yield from _client(setup_settings, "127.0.0.1")


@pytest.fixture
def remote(setup_settings) -> Iterator[TestClient]:
    yield from _client(setup_settings, "10.0.0.5")


def _users(client: TestClient) -> list[User]:
    with make_sessionmaker(client.app.state.engine)() as db:
        return list(db.scalars(select(User)))


def test_status_pending_when_hash_file_and_no_users(local):
    r = local.get(f"{API}/setup/status")
    assert r.status_code == 200
    assert r.json() == {"pending": True}


def test_status_404_for_non_loopback_peer(remote):
    assert remote.get(f"{API}/setup/status").status_code == 404
    assert remote.post(f"{API}/setup/first-admin", json=BODY).status_code == 404


def test_x_forwarded_for_loopback_from_remote_peer_is_still_404(remote):
    r = remote.get(f"{API}/setup/status", headers={"X-Forwarded-For": "127.0.0.1"})
    assert r.status_code == 404


def test_status_404_when_users_exist(local):
    assert local.post(f"{API}/setup/first-admin", json=BODY).status_code == 201
    assert local.get(f"{API}/setup/status").json() == {"pending": False}


def test_setup_not_pending_without_hash_file(settings):
    for c in _client(settings, "127.0.0.1"):
        assert c.get(f"{API}/setup/status").json() == {"pending": False}
        assert c.post(f"{API}/setup/first-admin", json=BODY).status_code == 404


def test_first_admin_created_audited_and_files_removed(local, setup_files):
    r = local.post(f"{API}/setup/first-admin", json=BODY)
    assert r.status_code == 201
    assert r.json() == {"username": "itadmin"}
    users = _users(local)
    assert [(u.username, u.role.value) for u in users] == [("itadmin", "admin")]
    with make_sessionmaker(local.app.state.engine)() as db:
        actions = [e.action for e in db.scalars(select(AuditEvent))]
    assert "setup.first_admin" in actions
    assert not any(p.exists() for p in setup_files)
    signin = local.post(
        f"{API}/auth/login", json={"username": "itadmin", "password": BODY["password"]}
    )
    assert signin.status_code == 200


def test_code_accepts_lowercase_and_dashes(local):
    body = dict(BODY, code="abcd-efgh-ijkl-mnop-qrst-uvwx-yz")
    assert local.post(f"{API}/setup/first-admin", json=body).status_code == 201


def test_wrong_code_403_and_rate_limited(local, setup_settings):
    bad = dict(BODY, code="WRONGWRONGWRONG")
    limit = setup_settings.login_attempts_per_minute
    for _ in range(limit):
        assert local.post(f"{API}/setup/first-admin", json=bad).status_code == 403
    assert local.post(f"{API}/setup/first-admin", json=bad).status_code == 429
    assert _users(local) == []


def test_second_post_after_success_is_404(local):
    assert local.post(f"{API}/setup/first-admin", json=BODY).status_code == 201
    again = dict(BODY, username="second")
    assert local.post(f"{API}/setup/first-admin", json=again).status_code == 404


def test_short_password_422(local):
    r = local.post(f"{API}/setup/first-admin", json=dict(BODY, password="short"))
    assert r.status_code == 422
    assert _users(local) == []


def test_concurrent_first_admin_requests_create_exactly_one(local):
    from concurrent.futures import ThreadPoolExecutor

    bodies = [dict(BODY, username=f"admin{i}") for i in range(6)]
    with ThreadPoolExecutor(max_workers=6) as pool:
        codes = list(
            pool.map(lambda b: local.post(f"{API}/setup/first-admin", json=b).status_code, bodies)
        )
    assert codes.count(201) == 1, codes
    assert len(_users(local)) == 1
