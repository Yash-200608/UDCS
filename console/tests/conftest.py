"""Console tests run the real controller in process (see portal/tests/conftest.py).

The "browser" is a TestClient bound to https://console.test, the configured public
origin, so `Secure` cookies round-trip as they would in a browser.
"""

from __future__ import annotations

import os
import re
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import text

from udcs_console.app import create_console_app
from udcs_console.settings import ConsoleSettings
from udcs_controller.auth.permissions import Role
from udcs_controller.auth.service import create_user
from udcs_controller.config import Settings
from udcs_controller.database.migrate import upgrade_to_head
from udcs_controller.main import create_app

PASSWORD = "correct-horse-battery"
PUBLIC = "https://console.test"
CONTROLLER = "https://controller.test"
CSRF_FIELD = re.compile(r'name="csrf" value="([^"]+)"')


class FakeClock:
    def __init__(self) -> None:
        self.now = datetime(2026, 1, 5, 9, 0, tzinfo=UTC)

    def __call__(self) -> datetime:
        return self.now


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock()


@pytest.fixture
def controller(tmp_path, clock) -> Iterator[FastAPI]:
    url = (
        os.environ.get("UDCS_TEST_DATABASE_URL") or f"sqlite:///{(tmp_path / 'udcs.db').as_posix()}"
    )
    if os.environ.get("UDCS_REQUIRE_POSTGRES") == "1" and not url.startswith("postgresql"):
        pytest.fail("UDCS_REQUIRE_POSTGRES=1 but the test database is not PostgreSQL")
    settings = Settings(database_url=url, log_json=False, blob_dir=str(tmp_path / "blobs"))
    application = create_app(settings, clock=clock)
    engine = application.state.engine
    if engine.dialect.name == "postgresql":  # CI: fresh schema per test
        with engine.begin() as connection:
            connection.execute(text("DROP SCHEMA public CASCADE"))
            connection.execute(text("CREATE SCHEMA public"))
    upgrade_to_head(engine)
    with application.state.sessionmaker() as db:
        for username, role in (
            ("ada", Role.RESEARCHER),
            ("sam", Role.STUDENT),
            ("root", Role.ADMIN),
        ):
            create_user(
                db, username=username, display_name=username.title(), password=PASSWORD, role=role
            )
        db.commit()
    yield application
    application.state.engine.dispose()


@pytest.fixture
def console_settings(tmp_path) -> ConsoleSettings:
    return ConsoleSettings(
        controller_url=CONTROLLER, public_origin=PUBLIC, tmp_dir=tmp_path / "web", log_json=False
    )


@pytest.fixture
def issued_tokens() -> list[str]:
    """Every controller token a web app received from POST /auth/login."""
    return []


@pytest.fixture
def http_factory(controller, issued_tokens) -> Callable[[Any], httpx.Client]:
    def capture(response: httpx.Response) -> None:
        if response.request.url.path.endswith("/auth/login") and response.status_code == 200:
            response.read()
            issued_tokens.append(response.json()["access_token"])

    def _factory(settings: Any) -> httpx.Client:
        http = TestClient(controller, base_url=settings.controller_url + "/api/v1")
        http.event_hooks["response"] = [capture]
        return http

    return _factory


@pytest.fixture
def console_app(console_settings, http_factory, clock) -> FastAPI:
    return create_console_app(console_settings, http_factory=http_factory, clock=clock)


class Browser:
    """A TestClient that behaves like a same-origin browser page: unsafe requests carry
    Origin and Sec-Fetch-Site the way Chromium and Firefox send them."""

    def __init__(self, client: TestClient, origin: str = PUBLIC) -> None:
        self.client = client
        self.origin = origin
        self.responses: list[httpx.Response] = []

    def get(self, url: str, **kwargs: Any) -> httpx.Response:
        response = self.client.get(url, **kwargs)
        self.responses.append(response)
        return response

    def post(self, url: str, **kwargs: Any) -> httpx.Response:
        headers = dict(kwargs.pop("headers", None) or {})
        headers.setdefault("Origin", self.origin)
        headers.setdefault("Sec-Fetch-Site", "same-origin")
        response = self.client.post(url, headers=headers, **kwargs)
        self.responses.append(response)
        return response

    @staticmethod
    def csrf_from(response: httpx.Response) -> str:
        match = CSRF_FIELD.search(response.text)
        assert match, response.text
        return match.group(1)

    def signin(self, username: str = "root", password: str = PASSWORD) -> httpx.Response:
        page = self.get("/signin")
        assert page.status_code == 200, page.text
        data = {"csrf": self.csrf_from(page), "username": username, "password": password}
        return self.post("/signin", data=data)


@pytest.fixture
def browser(console_app) -> Iterator[Browser]:
    with TestClient(console_app, base_url=PUBLIC, follow_redirects=False) as client:
        yield Browser(client)


def controller_me(controller: FastAPI, token: str) -> int:
    """Status of GET /auth/me at the controller with `token`, bypassing the console."""
    with TestClient(controller, base_url="https://testserver") as direct:
        return direct.get(
            "/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"}
        ).status_code


@pytest.fixture
def h() -> SimpleNamespace:
    """Helpers for test modules (importlib mode cannot import conftest directly)."""
    return SimpleNamespace(
        PASSWORD=PASSWORD,
        PUBLIC=PUBLIC,
        CONTROLLER=CONTROLLER,
        Browser=Browser,
        controller_me=controller_me,
    )
