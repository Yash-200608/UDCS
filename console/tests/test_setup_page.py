"""Console first-run /setup page: only for a loopback browser, only while the controller
says setup is pending (server MSI design, builder-check resolution 1)."""

from __future__ import annotations

import hashlib
import os
import re
from collections.abc import Iterator

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select, text

from udcs_console.app import create_console_app
from udcs_console.settings import ConsoleSettings
from udcs_controller.auth.models import User
from udcs_controller.config import Settings
from udcs_controller.database.migrate import upgrade_to_head
from udcs_controller.main import create_app

CODE = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
PUBLIC = "https://udcs-server.campus.test:8444"
LOCAL = "https://localhost:8444"
CSRF_FIELD = re.compile(r'name="csrf" value="([^"]+)"')
STYLE_ATTR = re.compile(r"\sstyle=", re.I)


@pytest.fixture
def fresh_controller(tmp_path) -> Iterator[FastAPI]:
    """A controller with no users and a setup-code hash file (a fresh install)."""
    url = (
        os.environ.get("UDCS_TEST_DATABASE_URL") or f"sqlite:///{(tmp_path / 'udcs.db').as_posix()}"
    )
    hash_file = tmp_path / "setup-code.sha256"
    hash_file.write_text(hashlib.sha256(CODE.encode()).hexdigest(), encoding="ascii")
    settings = Settings(
        database_url=url,
        log_json=False,
        blob_dir=str(tmp_path / "blobs"),
        setup_hash_file=str(hash_file),
        setup_code_file=str(tmp_path / "setup-code.txt"),
    )
    app = create_app(settings)
    engine = app.state.engine
    if engine.dialect.name == "postgresql":
        with engine.begin() as connection:
            connection.execute(text("DROP SCHEMA public CASCADE"))
            connection.execute(text("CREATE SCHEMA public"))
    upgrade_to_head(engine)
    yield app
    engine.dispose()


@pytest.fixture
def console_app(fresh_controller, tmp_path) -> FastAPI:
    settings = ConsoleSettings(
        controller_url="https://controller.test",
        public_origin=PUBLIC,
        port=8444,
        setup_route_enabled=True,
        tmp_dir=tmp_path / "web",
        log_json=False,
    )

    def factory(s) -> TestClient:
        # The console reaches the controller over loopback on the server itself.
        return TestClient(
            fresh_controller, base_url=s.controller_url + "/api/v1", client=("127.0.0.1", 40000)
        )

    return create_console_app(settings, http_factory=factory)


def _browser(app: FastAPI, base: str, peer: str) -> TestClient:
    return TestClient(app, base_url=base, client=(peer, 50000), follow_redirects=False)


def _post(c: TestClient, origin: str, data: dict) -> object:
    return c.post("/setup", data=data, headers={"Origin": origin, "Sec-Fetch-Site": "same-origin"})


def _form(c: TestClient) -> dict:
    page = c.get("/setup")
    assert page.status_code == 200, page.text
    return {
        "csrf": CSRF_FIELD.search(page.text).group(1),
        "code": CODE,
        "username": "itadmin",
        "display_name": "IT Admin",
        "password": "a-long-enough-password",
        "password2": "a-long-enough-password",
    }


def _users(controller: FastAPI) -> list[str]:
    with controller.state.sessionmaker() as db:
        return [u.username for u in db.scalars(select(User))]


def test_setup_form_renders_for_loopback_when_pending(console_app):
    with _browser(console_app, LOCAL, "127.0.0.1") as c:
        page = c.get("/setup")
    assert page.status_code == 200
    assert 'name="code"' in page.text and 'name="password2"' in page.text


def test_setup_404_for_lan_peer_even_with_localhost_host(console_app):
    with _browser(console_app, LOCAL, "10.1.2.3") as c:
        assert c.get("/setup").status_code in (400, 404)
    with _browser(console_app, PUBLIC, "10.1.2.3") as c:
        assert c.get("/setup").status_code == 404


def test_setup_404_when_not_pending(console_app, fresh_controller):
    with _browser(console_app, LOCAL, "127.0.0.1") as c:
        assert _post(c, LOCAL, _form(c)).status_code == 303
        assert c.get("/setup").status_code == 404


def test_setup_success_redirects_to_signin_notice(console_app, fresh_controller):
    with _browser(console_app, LOCAL, "127.0.0.1") as c:
        r = _post(c, LOCAL, _form(c))
        assert r.status_code == 303
        assert r.headers["location"] == "/signin?notice=admin-created"
    assert _users(fresh_controller) == ["itadmin"]
    with _browser(console_app, PUBLIC, "10.1.2.3") as c:
        page = c.get("/signin?notice=admin-created")
    assert "Administrator created. Sign in." in page.text


def test_setup_post_requires_csrf(console_app, fresh_controller):
    with _browser(console_app, LOCAL, "127.0.0.1") as c:
        data = _form(c)
        data["csrf"] = "forged"
        assert _post(c, LOCAL, data).status_code == 403
        data = _form(c)
        assert _post(c, "https://evil.test", data).status_code == 403
    assert _users(fresh_controller) == []


def test_password_mismatch_inline(console_app, fresh_controller):
    with _browser(console_app, LOCAL, "127.0.0.1") as c:
        data = _form(c) | {"password2": "something-else-entirely"}
        r = _post(c, LOCAL, data)
    assert r.status_code == 422
    assert "The passwords don&#39;t match" in r.text or "The passwords don't match" in r.text
    assert _users(fresh_controller) == []


def test_wrong_code_inline(console_app, fresh_controller):
    with _browser(console_app, LOCAL, "127.0.0.1") as c:
        r = _post(c, LOCAL, _form(c) | {"code": "WRONGWRONGWRONG"})
    assert r.status_code == 403
    assert "That setup code is wrong" in r.text


def test_other_routes_refuse_localhost_host_when_public_origin_set(console_app):
    with _browser(console_app, LOCAL, "127.0.0.1") as c:
        assert c.get("/signin").status_code == 400
        assert c.get("/").status_code == 400


def test_setup_page_passes_csp_lint(console_app):
    with _browser(console_app, LOCAL, "127.0.0.1") as c:
        page = c.get("/setup")
    assert not STYLE_ATTR.search(page.text)
    assert "<script>" not in page.text and " on" + "click=" not in page.text


def test_setup_route_off_by_default(fresh_controller, tmp_path):
    settings = ConsoleSettings(
        controller_url="https://controller.test",
        public_origin=PUBLIC,
        port=8444,
        tmp_dir=tmp_path / "web2",
        log_json=False,
    )
    app = create_console_app(
        settings,
        http_factory=lambda s: TestClient(
            fresh_controller, base_url=s.controller_url + "/api/v1", client=("127.0.0.1", 1)
        ),
    )
    with _browser(app, LOCAL, "127.0.0.1") as c:
        assert c.get("/setup").status_code == 400
    with _browser(app, PUBLIC, "127.0.0.1") as c:
        assert c.get("/setup").status_code == 404
