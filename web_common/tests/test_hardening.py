"""Regression tests for the W0 web security review: L2, L4, L5, I1, I2, I6."""

from __future__ import annotations

import logging
from datetime import timedelta

import httpx
import pytest
from fastapi.testclient import TestClient
from starlette.requests import Request

from udcs_web_common.controller import api_for_token
from udcs_web_common.logging import redact
from udcs_web_common.pages import render
from udcs_web_common.security import host_allowed
from udcs_web_common.sessions import SessionStore
from udcs_web_common.settings import WebSettings, normal_origin

PUBLIC = "https://portal.test"
T0_USER = {"id": "u1", "username": "ada", "display_name": "Ada", "role": "researcher"}


# -- L2: the shared controller client never keeps or sends cookies ------------------------


def test_shared_client_never_stores_or_sends_controller_cookies(make_web_app, web_settings):
    seen: list[httpx.Request] = []

    def controller(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        token = request.headers.get("authorization", "")
        headers = {}
        if token.endswith("udcs_s_userA"):
            headers["set-cookie"] = "affinity=user-a-only; Path=/; Secure; HttpOnly"
        return httpx.Response(200, json={"id": "x"}, headers=headers)

    def factory(settings: WebSettings) -> httpx.Client:
        return httpx.Client(
            base_url=settings.controller_url + "/api/v1",
            transport=httpx.MockTransport(controller),
        )

    app = make_web_app(web_settings, factory)
    http = app.state.http
    api_for_token(http, "udcs_s_userA").me()
    api_for_token(http, "udcs_s_userB").me()
    api_for_token(http, "udcs_s_userA").me()
    assert len(seen) == 3
    assert all("cookie" not in request.headers for request in seen)
    assert len(http.cookies.jar) == 0


# -- L4: session-store eviction (app level) ----------------------------------------------


def test_one_account_cannot_evict_other_users(
    make_web_app, web_settings, http_factory, controller, h
):
    settings = web_settings.model_copy(update={"max_sessions": 4, "max_sessions_per_user": 2})
    app = make_web_app(settings, http_factory)
    with TestClient(app, base_url=PUBLIC, follow_redirects=False) as client:
        admin = h.Browser(client)
        assert admin.signin("admin").status_code == 303
        admin_sid = admin.sid()
        ada_browsers = []
        for _ in range(5):
            b = h.Browser(TestClient(app, base_url=PUBLIC, follow_redirects=False))
            assert b.signin("ada").status_code == 303
            ada_browsers.append((b, h.token_of(app, b.sid())))
        assert app.state.store.get(admin_sid, app.state.clock(), touch=False) is not None
        assert len(app.state.store) == 3  # admin + ada's newest two
        live = [b.get("/").status_code for b, _ in ada_browsers]
        assert live == [303, 303, 303, 200, 200]
        # the evicted ones were logged out at the controller, not left valid
        assert [h.controller_me(controller, t) for _, t in ada_browsers[:3]] == [401] * 3


def test_settings_default_per_user_cap():
    settings = WebSettings(controller_url="https://c.test", cookie_name="__Host-x")
    assert settings.max_sessions_per_user == 5


def test_store_logs_evictions(caplog):
    from datetime import UTC, datetime

    t0 = datetime(2026, 1, 5, 9, 0, tzinfo=UTC)
    store = SessionStore(idle=timedelta(minutes=30), max_sessions=10, max_per_user=1)
    caplog.set_level(logging.WARNING, logger="udcs.web.sessions")
    store.create("udcs_s_a", T0_USER, t0 + timedelta(hours=1), t0)
    store.create("udcs_s_b", T0_USER, t0 + timedelta(hours=1), t0)
    (record,) = [r for r in caplog.records if "evicted" in r.getMessage()]
    assert "per-user" in record.getMessage()
    assert record.user_id == "u1"


# -- L5: redaction -----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "secret"),
    [
        ("node token udcs_n_Node-Secret_42 used", "udcs_n_Node-Secret_42"),
        ("cookie __Host-udcs_portal=AbCdEf123-_x; Path=/", "AbCdEf123-_x"),
        ("Set-Cookie: __Host-udcs_console=zzSID; Secure", "zzSID"),
        ("Cookie: session=abc123; other=def456", "abc123"),
        ("cookie: session=abc123; other=def456", "def456"),
        ("COOKIE=topsecretvalue", "topsecretvalue"),
        ("Authorization: Basic dXNlcjpwYXNz", "dXNlcjpwYXNz"),
        ("authorization: Token raw-token-value", "raw-token-value"),
        ("headers={'cookie': 'sid=leaky', 'accept': '*/*'}", "leaky"),
        ("Headers({'authorization': 'Digest abc-def'})", "abc-def"),
    ],
)
def test_redact_more_secret_shapes(text, secret):
    out = redact(text)
    assert secret not in out, out
    assert "[redacted]" in out


def test_redact_leaves_ordinary_text():
    for text in (
        "cookie_name must look like __Host-<letters>",
        "the cookie was cleared",
        "signed in",
    ):
        assert redact(text) == text


# -- I1: host check ----------------------------------------------------------------------


@pytest.fixture
def public_settings(tmp_path) -> WebSettings:
    return WebSettings(
        controller_url="https://c.test", public_origin=PUBLIC, cookie_name="__Host-x"
    )


@pytest.mark.parametrize(
    "host",
    [
        "portal.test?x=1",
        "portal.test#frag",
        "portal.test/evil",
        "portal.test\\evil",
        "user@portal.test",
        "portal.test@evil.test",
        "portal.test ",
        " portal.test",
        "portal.test\tx",
        "portal .test",
    ],
)
def test_host_with_url_syntax_or_whitespace_is_refused(host, public_settings):
    assert host_allowed(host, public_settings) is False


def test_plain_hosts_still_allowed(public_settings):
    assert host_allowed("portal.test", public_settings)
    assert host_allowed("portal.test:443", public_settings)
    assert not host_allowed("portal.test:444", public_settings)


def test_host_with_query_is_refused_end_to_end(browser):
    assert browser.get("/signin", headers={"Host": "portal.test?x"}).status_code == 400


# -- I2: trailing-dot origins ------------------------------------------------------------


def test_normal_origin_keeps_a_trailing_dot():
    assert normal_origin("https://portal.test.") == "https://portal.test."
    assert normal_origin("https://portal.test.") != normal_origin("https://portal.test")


def test_trailing_dot_origin_does_not_match(browser, h):
    assert browser.signin().status_code == 303
    csrf = browser.page_csrf("/")
    response = browser.post(
        "/echo", data={"csrf": csrf, "value": "x"}, headers={"Origin": "https://portal.test."}
    )
    assert response.status_code == 403
    assert h.ECHOED == []


def test_trailing_dot_host_is_refused(public_settings):
    assert host_allowed("portal.test.", public_settings) is False


# -- I6: templates get no Request object -------------------------------------------------


def test_request_is_not_in_the_template_context(web_app, tmp_path):
    scope = {
        "type": "http",
        "method": "GET",
        "path": "/",
        "headers": [(b"host", b"portal.test")],
        "query_string": b"",
        "scheme": "https",
        "app": web_app,
    }
    env = web_app.state.templates
    env.loader.searchpath.insert(0, str(tmp_path))
    (tmp_path / "probe.html").write_text(
        "{{ 'request:yes' if request is defined else 'request:no' }}", encoding="utf-8"
    )
    response = render(Request(scope), "probe.html")
    assert response.body.decode() == "request:no"
