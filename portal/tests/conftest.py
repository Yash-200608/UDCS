"""Portal tests run the real controller in process (like web_common/tests/conftest.py).

The portal's `http_factory` returns a TestClient bound to the controller app, so every
call goes through the real routes, auth and database. The "browser" is a TestClient
bound to https://portal.test, the configured public origin, so `Secure` cookies
round-trip as they would in a browser. (web_common's conftest cannot be imported under
importlib mode, so the minimal fixtures are repeated here.)
"""

from __future__ import annotations

import os
import re
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import text

from udcs_controller.auth.permissions import Role
from udcs_controller.auth.service import create_user
from udcs_controller.config import Settings
from udcs_controller.database.migrate import upgrade_to_head
from udcs_controller.main import create_app
from udcs_portal.app import create_portal_app
from udcs_portal.settings import PortalSettings
from udcs_shared.agent_api import PROTOCOL_VERSION
from udcs_shared.hardware import (
    CpuInfo,
    GpuInfo,
    HardwareInventory,
    MemoryInfo,
    OsInfo,
)
from udcs_shared.jobs import expected_checksum
from udcs_shared.telemetry import TelemetrySnapshot

PASSWORD = "correct-horse-battery"
PUBLIC = "https://portal.test"
CONTROLLER = "https://controller.test"
CSRF_FIELD = re.compile(r'name="csrf" value="([^"]+)"')


class FakeClock:
    def __init__(self) -> None:
        self.now = datetime(2026, 1, 5, 9, 0, tzinfo=UTC)

    def __call__(self) -> datetime:
        return self.now

    def advance(self, **kwargs: float) -> None:
        self.now += timedelta(**kwargs)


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
            ("admin", Role.ADMIN),
        ):
            create_user(
                db, username=username, display_name=username.title(), password=PASSWORD, role=role
            )
        db.commit()
    yield application
    application.state.engine.dispose()


@pytest.fixture
def portal_settings(tmp_path) -> PortalSettings:
    return PortalSettings(
        controller_url=CONTROLLER, public_origin=PUBLIC, tmp_dir=tmp_path / "web", log_json=False
    )


@pytest.fixture
def issued_tokens() -> list[str]:
    """Every controller token the portal received from POST /auth/login."""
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
def portal_app(portal_settings, http_factory, clock) -> FastAPI:
    return create_portal_app(portal_settings, http_factory=http_factory, clock=clock)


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

    def signin(self, username: str = "ada", password: str = PASSWORD) -> httpx.Response:
        page = self.get("/signin")
        assert page.status_code == 200, page.text
        data = {"csrf": self.csrf_from(page), "username": username, "password": password}
        return self.post("/signin", data=data)


@pytest.fixture
def browser(portal_app) -> Iterator[Browser]:
    with TestClient(portal_app, base_url=PUBLIC, follow_redirects=False) as client:
        yield Browser(client)


def controller_me(controller: FastAPI, token: str) -> int:
    """Status of GET /auth/me at the controller with `token`, bypassing the portal."""
    with TestClient(controller, base_url="https://testserver") as direct:
        return direct.get(
            "/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"}
        ).status_code


def api_client(controller: FastAPI, username: str) -> TestClient:
    """A direct controller client signed in as `username` (bypasses the portal)."""
    http = TestClient(controller, base_url="https://controller.test/api/v1")
    token = http.post("/auth/login", json={"username": username, "password": PASSWORD}).json()
    http.headers["Authorization"] = f"Bearer {token['access_token']}"
    return http


def submit_job(controller: FastAPI, username: str, name: str = "demo", **fields: Any) -> dict:
    body = {"name": name, "kind": "cpu", "total_units": 1000, **fields}
    made = api_client(controller, username).post("/jobs", json=body)
    assert made.status_code == 201, made.text
    return made.json()


class SimulatedNode:
    """A lab machine that talks to the real node API (same pattern as client/tests).

    It executes nothing. It holds the jobs it claimed and reports every one of them on
    each sync, as a real agent does (a job left out of a sync is requeued)."""

    def __init__(
        self, controller: FastAPI, clock: Callable[[], datetime], hostname: str = "SIM-01"
    ) -> None:
        self.clock = clock
        admin = api_client(controller, "admin")
        key = admin.post(
            "/admin/enrollment-keys",
            json={
                "lab": "SIM-LAB",
                "ttl_minutes": 60,
                "max_uses": 1,
                "auto_approve": True,
                "note": "t",
            },
        )
        assert key.status_code == 201, key.text
        self.inventory = HardwareInventory(
            agent_version="0.1.0",
            os=OsInfo(system="Windows", release="11", version="10.0.22631", hostname=hostname),
            cpu=CpuInfo(
                model="x",
                architecture="AMD64",
                physical_cores=4,
                logical_cores=8,
                max_frequency_mhz=3000.0,
            ),
            memory=MemoryInfo(total_bytes=16 * 2**30),
            network_interfaces=[],
            gpus=[
                GpuInfo(
                    index=0,
                    vendor="nvidia",
                    name="RTX 3060",
                    memory_total_bytes=12 * 2**30,
                    compute_capability="8.6",
                    driver_version="551.86",
                    cuda_driver_version="12.4",
                )
            ],
        )
        self.http = TestClient(controller, base_url="https://controller.test/api/v1")
        enrolled = self.http.post(
            "/agent/enroll",
            json={
                "enrollment_token": key.json()["key"],
                "protocol_version": PROTOCOL_VERSION,
                "inventory": self.inventory.model_dump(mode="json"),
            },
        )
        assert enrolled.status_code == 201, enrolled.text
        self.http.headers["Authorization"] = f"Bearer {enrolled.json()['node_credential']}"
        self.held: dict[str, dict] = {}
        self.heartbeat()

    def heartbeat(self, cpu_percent: float = 12.5) -> None:
        telemetry = TelemetrySnapshot(
            collected_at=self.clock(),
            cpu_percent=cpu_percent,
            memory_total_bytes=16 * 2**30,
            memory_available_bytes=10 * 2**30,
            disk_free_bytes=200 * 2**30,
            uptime_seconds=3600.0,
        )
        response = self.http.post(
            "/agent/heartbeat",
            json={
                "protocol_version": PROTOCOL_VERSION,
                "telemetry": telemetry.model_dump(mode="json"),
                "inventory_fingerprint": self.inventory.fingerprint(),
            },
        )
        assert response.status_code == 200, response.text

    def _sync(self, *, accept: bool) -> dict:
        body = {
            "protocol_version": PROTOCOL_VERSION,
            "reports": list(self.held.values()),
            "capacity": {
                "accept": accept,
                "slots": 1 if accept else 0,
                "kinds": ["cpu", "memory", "disk", "gpu"] if accept else [],
                "memory_available_mb": 4096,
            },
        }
        response = self.http.post("/agent/jobs/sync", json=body)
        assert response.status_code == 200, response.text
        return response.json()

    def claim(self) -> dict:
        """Take one queued job; it is held as `assigned` until reported."""
        [assignment] = self._sync(accept=True)["assignments"]
        job_id, attempt = assignment["job_id"], assignment["attempt"]
        self.held[job_id] = {
            "job_id": job_id,
            "attempt": attempt,
            "state": "waiting",
            "units_done": 0,
        }
        return assignment

    def report(
        self, job_id: str, state: str = "running", units_done: int = 0, **extra: Any
    ) -> None:
        """Report `state` (running, throttled, paused, checkpointing, ...) for a held job."""
        held = self.held[job_id]
        held.update({"state": state, "units_done": units_done, **extra})
        self._sync(accept=False)

    def complete(self, job_id: str, units: int) -> None:
        """Finish a catalog job with a valid result checksum."""
        held = self.held[job_id]
        held.update(
            {
                "state": "completed",
                "units_done": units,
                "result": {"units": units, "checksum": str(expected_checksum(units))},
            }
        )
        self._sync(accept=False)
        del self.held[job_id]


@pytest.fixture
def h() -> SimpleNamespace:
    """Helpers for test modules (importlib mode cannot import conftest directly)."""
    return SimpleNamespace(
        PASSWORD=PASSWORD,
        PUBLIC=PUBLIC,
        Browser=Browser,
        controller_me=controller_me,
        SimulatedNode=SimulatedNode,
        api_client=api_client,
        submit_job=submit_job,
    )
