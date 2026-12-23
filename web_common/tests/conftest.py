"""Web tests drive the real controller in-process, like client/tests/conftest.py.

The BFF's `http_factory` returns a TestClient bound to the controller app, so every
controller call goes through the real routes, auth and database. The "browser" is a
TestClient bound to https://portal.test (the configured public origin), so `Secure`
cookies round-trip exactly as a browser on that origin would send them.
"""

from __future__ import annotations

import os
import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Annotated, Any

import httpx
import pytest
from fastapi import APIRouter, Depends, FastAPI, Form, Request
from fastapi.responses import PlainTextResponse, Response
from fastapi.testclient import TestClient
from sqlalchemy import text

from udcs_client.api import Api
from udcs_client.output import ClientError
from udcs_controller.auth.permissions import Role
from udcs_controller.auth.service import create_user
from udcs_controller.config import Settings
from udcs_controller.database.migrate import upgrade_to_head
from udcs_controller.main import create_app
from udcs_web_common.app import create_web_app
from udcs_web_common.auth import SigninError, signin, signout
from udcs_web_common.controller import api_for
from udcs_web_common.pages import render
from udcs_web_common.sessions import Session, current_session
from udcs_web_common.settings import WebSettings

PASSWORD = "correct-horse-battery"
PUBLIC = "https://portal.test"
CONTROLLER = "https://controller.test"
COOKIE = "__Host-udcs_test"
PRE_COOKIE = COOKIE + "_pre"
TEMPLATES = Path(__file__).resolve().parent / "templates"
CSRF_FIELD = re.compile(r'name="csrf" value="([^"]+)"')


class FakeClock:
    def __init__(self) -> None:
        self.now = datetime(2026, 1, 5, 9, 0, tzinfo=UTC)

    def __call__(self) -> datetime:
        return self.now

    def advance(self, **kwargs: float) -> None:
        self.now += timedelta(**kwargs)


# -- the tiny test app -------------------------------------------------------------------

ECHOED: list[str] = []

router = APIRouter()


@router.get("/signin")
def signin_page(request: Request) -> Response:
    return render(request, "signin_test.html", {"error": None})


@router.post("/signin")
def signin_post(
    request: Request,
    username: Annotated[str, Form()],
    password: Annotated[str, Form()],
    next: Annotated[str | None, Form()] = None,
) -> Response:
    result = signin(request, username, password, next_path=next)
    if isinstance(result, SigninError):
        return render(
            request, "signin_test.html", {"error": result.message}, status_code=result.status_code
        )
    return result


@router.post("/signout")
def signout_post(request: Request) -> Response:
    return signout(request)


@router.get("/")
def home(request: Request, api: Annotated[Api, Depends(api_for)]) -> Response:
    me = api.me()
    return render(request, "home_test.html", {"display_name": me["display_name"]})


@router.get("/jobs")
def jobs(request: Request, api: Annotated[Api, Depends(api_for)]) -> Response:
    me = api.me()
    return render(request, "home_test.html", {"display_name": me["display_name"]})


@router.post("/echo")
def echo(
    session: Annotated[Session, Depends(current_session)], value: Annotated[str, Form()]
) -> Response:
    ECHOED.append(value)
    return PlainTextResponse("ok")


@router.post("/echo-json")
async def echo_json(request: Request) -> Response:
    """A JSON endpoint (htmx/fetch style): the CSRF token can only come in the header."""
    ECHOED.append(str((await request.json())["value"]))
    return PlainTextResponse("ok")


# The per-route override hook for a future upload route: this one route accepts up to
# 200 KB; every other route keeps the app-wide BODY_LIMIT.
@router.post("/big", max_body_size=200_000)
async def big(request: Request) -> Response:
    return PlainTextResponse(str(len(await request.body())))


@router.get("/controller-error/{status}")
def controller_error(
    status: int, session: Annotated[Session, Depends(current_session)]
) -> Response:
    raise ClientError("controller said no", status=status)


@router.get("/boom")
def boom() -> Response:
    raise RuntimeError("kaboom Bearer udcs_s_leakedtoken123")


def csrf_failure(request: Request) -> Response | None:
    """The sign-in form again, with a fresh token; other pages get the default."""
    if request.url.path != "/signin":
        return None
    return render(
        request, "signin_test.html", {"error": "This form expired. Sign in again."}, status_code=403
    )


# -- fixtures ----------------------------------------------------------------------------


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock()


@pytest.fixture(autouse=True)
def _reset_echo() -> Iterator[None]:
    ECHOED.clear()
    yield
    ECHOED.clear()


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
        for username, role in (("ada", Role.RESEARCHER), ("admin", Role.ADMIN)):
            create_user(
                db, username=username, display_name=username.title(), password=PASSWORD, role=role
            )
        db.commit()
    yield application
    application.state.engine.dispose()


@dataclass
class Recorder:
    """Every request the BFF sends to the controller: (method, path, headers)."""

    requests: list[tuple[str, str, httpx.Headers]] = field(default_factory=list)

    def __call__(self, request: httpx.Request) -> None:
        self.requests.append((request.method, request.url.path, request.headers))


@pytest.fixture
def recorder() -> Recorder:
    return Recorder()


@pytest.fixture
def web_settings(tmp_path) -> WebSettings:
    return WebSettings(
        controller_url=CONTROLLER,
        public_origin=PUBLIC,
        cookie_name=COOKIE,
        tmp_dir=tmp_path / "web",
        log_json=False,
    )


@pytest.fixture
def http_factory(controller, recorder) -> Callable[[WebSettings], httpx.Client]:
    def _factory(settings: WebSettings) -> httpx.Client:
        http = TestClient(controller, base_url=settings.controller_url + "/api/v1")
        http.event_hooks["request"] = [recorder]
        return http

    return _factory


@pytest.fixture
def make_web_app(clock) -> Callable[..., FastAPI]:
    def _make(settings: WebSettings, http_factory: Callable[[WebSettings], httpx.Client]):
        return create_web_app(
            settings,
            name="UDCS test",
            routers=[router],
            template_dirs=[TEMPLATES],
            http_factory=http_factory,
            clock=clock,
            csrf_failure=csrf_failure,
        )

    return _make


@pytest.fixture
def web_app(make_web_app, web_settings, http_factory) -> FastAPI:
    return make_web_app(web_settings, http_factory)


class Browser:
    """A TestClient that behaves like a same-origin browser page: unsafe requests carry
    Origin and Sec-Fetch-Site the way Chromium and Firefox send them."""

    def __init__(self, client: TestClient, origin: str = PUBLIC) -> None:
        self.client = client
        self.origin = origin
        self.responses: list[httpx.Response] = []

    @property
    def cookies(self) -> httpx.Cookies:
        return self.client.cookies

    def _keep(self, response: httpx.Response) -> httpx.Response:
        self.responses.append(response)
        return response

    def get(self, url: str, **kwargs: Any) -> httpx.Response:
        return self._keep(self.client.get(url, **kwargs))

    def post(self, url: str, *, same_origin: bool = True, **kwargs: Any) -> httpx.Response:
        headers = dict(kwargs.pop("headers", None) or {})
        if same_origin:
            headers.setdefault("Origin", self.origin)
            headers.setdefault("Sec-Fetch-Site", "same-origin")
        return self._keep(self.client.post(url, headers=headers, **kwargs))

    def csrf_from(self, response: httpx.Response) -> str:
        match = CSRF_FIELD.search(response.text)
        assert match, response.text
        return match.group(1)

    def signin(
        self, username: str = "ada", password: str = PASSWORD, **extra: str
    ) -> httpx.Response:
        page = self.get("/signin")
        assert page.status_code == 200, page.text
        data = {"csrf": self.csrf_from(page), "username": username, "password": password}
        data.update(extra)
        return self.post("/signin", data=data)

    def page_csrf(self, path: str = "/") -> str:
        return self.csrf_from(self.get(path))

    def sid(self) -> str | None:
        return self.client.cookies.get(COOKIE)


@pytest.fixture
def browser(web_app) -> Iterator[Browser]:
    with TestClient(web_app, base_url=PUBLIC, follow_redirects=False) as client:
        yield Browser(client)


def controller_me(controller: FastAPI, token: str) -> int:
    """Status of GET /auth/me at the controller with `token`, bypassing the BFF."""
    with TestClient(controller, base_url="https://testserver") as direct:
        return direct.get(
            "/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"}
        ).status_code


def token_of(web_app: FastAPI, sid: str) -> str:
    session = web_app.state.store.get(sid, web_app.state.clock(), touch=False)
    assert session is not None
    return session.token


def set_cookies(response: httpx.Response) -> dict[str, str]:
    """Set-Cookie headers keyed by cookie name (raw header text)."""
    out = {}
    for header in response.headers.get_list("set-cookie"):
        out[header.split("=", 1)[0]] = header
    return out


def cookie_attrs(header: str) -> dict[str, str]:
    parts = [p.strip() for p in header.split(";")]
    attrs = {}
    for part in parts[1:]:
        key, _, value = part.partition("=")
        attrs[key.lower()] = value
    return attrs


@pytest.fixture
def h():
    """Helpers for test modules (importlib mode cannot import conftest directly)."""
    from types import SimpleNamespace

    return SimpleNamespace(
        PASSWORD=PASSWORD,
        PUBLIC=PUBLIC,
        CONTROLLER=CONTROLLER,
        COOKIE=COOKIE,
        PRE_COOKIE=PRE_COOKIE,
        TEMPLATES=TEMPLATES,
        ECHOED=ECHOED,
        Browser=Browser,
        controller_me=controller_me,
        token_of=token_of,
        set_cookies=set_cookies,
        cookie_attrs=cookie_attrs,
    )
