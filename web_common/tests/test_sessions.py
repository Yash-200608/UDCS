"""Sessions, cookies, sign-in/out, idle expiry and the controller-401 path."""

from __future__ import annotations

import logging
from datetime import UTC, datetime, timedelta
from urllib.parse import parse_qs, urlsplit

import pytest
from fastapi.testclient import TestClient

from udcs_web_common.app import sweep
from udcs_web_common.errors import safe_next
from udcs_web_common.sessions import SessionStore

COOKIE = "__Host-udcs_test"
PRE_COOKIE = COOKIE + "_pre"
PUBLIC = "https://portal.test"

T0 = datetime(2026, 1, 5, 9, 0, tzinfo=UTC)
USER = {"id": "u1", "username": "ada", "display_name": "Ada", "role": "researcher"}


# -- SessionStore unit -------------------------------------------------------------------


def make_store(**kwargs) -> SessionStore:
    kwargs.setdefault("idle", timedelta(minutes=30))
    kwargs.setdefault("max_sessions", 10)
    return SessionStore(**kwargs)


def test_store_create_get_drop():
    store = make_store()
    s = store.create("udcs_s_tok", USER, T0 + timedelta(hours=12), T0)
    assert len(s.sid) >= 43 and len(s.csrf) >= 43 and s.sid != s.csrf
    assert store.get(s.sid, T0, touch=False) is s
    assert store.get("nope", T0, touch=False) is None
    assert store.get("", T0, touch=False) is None
    assert store.drop(s.sid) is s
    assert store.get(s.sid, T0, touch=False) is None
    assert store.drop(s.sid) is None


def test_store_repr_never_shows_secrets():
    store = make_store()
    s = store.create("udcs_s_secretvalue", USER, T0 + timedelta(hours=1), T0)
    text = repr(s) + str(s)
    assert "udcs_s_secretvalue" not in text
    assert s.sid not in text and s.csrf not in text


def test_store_idle_expiry_and_touch():
    store = make_store()
    s = store.create("t", USER, T0 + timedelta(hours=12), T0)
    # a poll (touch=False) does not extend the idle timer
    assert store.get(s.sid, T0 + timedelta(minutes=20), touch=False) is s
    assert store.get(s.sid, T0 + timedelta(minutes=31), touch=False) is None
    s2 = store.create("t2", USER, T0 + timedelta(hours=12), T0)
    assert store.get(s2.sid, T0 + timedelta(minutes=20), touch=True) is s2
    assert store.get(s2.sid, T0 + timedelta(minutes=45), touch=False) is s2


def test_store_respects_controller_expiry():
    store = make_store()
    s = store.create("t", USER, T0 + timedelta(minutes=10), T0)
    assert store.get(s.sid, T0 + timedelta(minutes=9), touch=True) is s
    assert store.get(s.sid, T0 + timedelta(minutes=10), touch=True) is None


def test_store_expired_removes_and_returns_only_expired():
    store = make_store()
    old = store.create("old", USER, T0 + timedelta(hours=12), T0)
    fresh = store.create("fresh", USER, T0 + timedelta(hours=12), T0 + timedelta(minutes=20))
    gone = store.expired(T0 + timedelta(minutes=31))
    assert [s.token for s in gone] == ["old"]
    assert store.get(old.sid, T0 + timedelta(minutes=31), touch=False) is None
    assert store.get(fresh.sid, T0 + timedelta(minutes=31), touch=False) is fresh
    assert store.expired(T0 + timedelta(minutes=31)) == []


def test_store_evicts_oldest_idle_at_capacity_and_reports_it():
    evicted = []
    store = make_store(max_sessions=2, on_evict=evicted.append)
    a = store.create("a", USER, T0 + timedelta(hours=1), T0)
    b = store.create("b", USER, T0 + timedelta(hours=1), T0 + timedelta(minutes=1))
    store.get(a.sid, T0 + timedelta(minutes=2), touch=True)  # a is now the more recent
    c = store.create("c", USER, T0 + timedelta(hours=1), T0 + timedelta(minutes=3))
    assert [s.token for s in evicted] == ["b"]
    assert len(store) == 2
    assert store.get(b.sid, T0 + timedelta(minutes=3), touch=False) is None
    assert store.get(c.sid, T0 + timedelta(minutes=3), touch=False) is c


def test_store_per_user_cap_evicts_that_users_own_oldest():
    evicted = []
    other = {**USER, "id": "u2", "username": "bob"}
    store = make_store(max_sessions=10, max_per_user=2, on_evict=evicted.append)
    bob = store.create("bob", other, T0 + timedelta(hours=1), T0)
    a1 = store.create("a1", USER, T0 + timedelta(hours=1), T0 + timedelta(minutes=1))
    a2 = store.create("a2", USER, T0 + timedelta(hours=1), T0 + timedelta(minutes=2))
    store.get(a1.sid, T0 + timedelta(minutes=3), touch=True)  # a2 is now ada's oldest
    a3 = store.create("a3", USER, T0 + timedelta(hours=1), T0 + timedelta(minutes=4))
    assert [s.token for s in evicted] == ["a2"]  # not bob, though bob is older
    now = T0 + timedelta(minutes=4)
    assert store.get(bob.sid, now, touch=False) is bob
    assert store.get(a1.sid, now, touch=False) is a1
    assert store.get(a3.sid, now, touch=False) is a3
    assert store.get(a2.sid, now, touch=False) is None


def test_store_full_evicts_an_ended_session_before_a_live_one():
    evicted = []
    other = {**USER, "id": "u2"}
    store = make_store(max_sessions=2, on_evict=evicted.append)
    # `live` is the longest idle, but still live; `short` has a recent last_active but
    # its controller session has already expired.
    live = store.create("live", USER, T0 + timedelta(hours=12), T0)
    store.create("short", other, T0 + timedelta(minutes=5), T0 + timedelta(minutes=1))
    now = T0 + timedelta(minutes=10)
    new = store.create("new", {**USER, "id": "u3"}, T0 + timedelta(hours=12), now)
    assert [s.token for s in evicted] == ["short"]
    assert store.get(live.sid, now, touch=False) is live
    assert store.get(new.sid, now, touch=False) is new


def test_store_drain_returns_everything():
    store = make_store()
    store.create("a", USER, T0 + timedelta(hours=1), T0)
    store.create("b", USER, T0 + timedelta(hours=1), T0)
    assert sorted(s.token for s in store.drain()) == ["a", "b"]
    assert len(store) == 0


# -- cookies and sign-in -----------------------------------------------------------------


def test_signin_sets_host_prefixed_cookie_with_flags(browser, h):
    response = browser.signin()
    assert response.status_code == 303
    assert response.headers["location"] == "/"
    cookies = h.set_cookies(response)
    assert COOKIE.startswith("__Host-")
    header = cookies[COOKIE]
    attrs = h.cookie_attrs(header)
    assert "secure" in attrs
    assert "httponly" in attrs
    assert attrs["samesite"].lower() == "strict"
    assert attrs["path"] == "/"
    assert "domain" not in attrs
    # a browser-session cookie: gone when the browser closes; the server enforces idle
    # and controller expiry itself (finding L3)
    assert "max-age" not in attrs and "expires" not in attrs
    # the short-lived pre-session cookie is cleared at sign-in
    assert int(h.cookie_attrs(cookies[PRE_COOKIE])["max-age"]) == 0
    home = browser.get("/")
    assert home.status_code == 200
    assert "Signed in as Ada" in home.text


def test_pre_session_cookie_has_the_same_flags(browser, h):
    page = browser.get("/signin")
    attrs = h.cookie_attrs(h.set_cookies(page)[PRE_COOKIE])
    assert "secure" in attrs and "httponly" in attrs and "domain" not in attrs
    assert attrs["samesite"].lower() == "strict" and attrs["path"] == "/"
    assert 0 < int(attrs["max-age"]) <= 600


def test_sid_rotates_on_signin(browser, web_app, controller, h):
    browser.cookies.set(COOKIE, "planted-by-attacker", domain="portal.test", path="/")
    response = browser.signin()
    assert response.status_code == 303
    first = browser.sid()
    assert first and first != "planted-by-attacker"
    first_token = h.token_of(web_app, first)

    # signing in again from a signed-in browser issues a new sid; the old session is
    # dropped here and logged out at the controller
    page = browser.get("/signin")
    again = browser.post(
        "/signin",
        data={
            "csrf": browser.csrf_from(page),
            "username": "ada",
            "password": "correct-horse-battery",
        },
    )
    assert again.status_code == 303
    second = browser.sid()
    assert second and second != first
    store = web_app.state.store
    assert store.get(first, web_app.state.clock(), touch=False) is None
    assert len(store) == 1
    assert h.controller_me(controller, first_token) == 401


def test_token_never_reaches_browser_or_logs(browser, caplog):
    caplog.set_level(logging.DEBUG)
    browser.get("/signin")
    browser.signin()
    browser.get("/")
    csrf = browser.page_csrf("/")
    browser.post("/echo", data={"csrf": csrf, "value": "x"})
    browser.get("/boom")
    browser.get("/nope")
    browser.get("/static/../../pyproject.toml")
    browser.post("/signout", data={"csrf": csrf})
    browser.get("/")
    assert len(browser.responses) >= 9
    for response in browser.responses:
        assert "udcs_s_" not in response.text
        for name, value in response.headers.multi_items():
            assert "udcs_s_" not in value, name
    assert caplog.records, "expected some log records"
    for record in caplog.records:
        text = record.getMessage() + (record.exc_text or "") + repr(vars(record))
        assert "udcs_s_" not in text, record.name
    # the planted token in /boom's exception was redacted, not dropped silently
    assert any("[redacted]" in (r.getMessage() + (r.exc_text or "")) for r in caplog.records)


def test_idle_timeout_logs_out_at_controller(browser, web_app, controller, clock, h):
    browser.signin()
    sid = browser.sid()
    token = h.token_of(web_app, sid)
    assert h.controller_me(controller, token) == 200
    clock.advance(minutes=31)
    assert sweep(web_app, clock()) == 1
    assert h.controller_me(controller, token) == 401
    assert len(web_app.state.store) == 0
    response = browser.get("/")
    assert response.status_code == 303
    assert response.headers["location"].startswith("/signin")


def test_idle_session_is_refused_before_the_sweep_runs(browser, clock):
    browser.signin()
    clock.advance(minutes=31)
    response = browser.get("/")
    assert response.status_code == 303
    assert response.headers["location"].startswith("/signin")


def test_poll_requests_do_not_extend_idle(browser, clock):
    browser.signin()
    clock.advance(minutes=20)
    assert browser.get("/", headers={"X-UDCS-Poll": "1"}).status_code == 200
    clock.advance(minutes=11)
    assert browser.get("/").status_code == 303


def test_session_cookie_is_a_browser_session_cookie(browser, h):
    attrs = h.cookie_attrs(h.set_cookies(browser.signin())[COOKIE])
    assert "max-age" not in attrs and "expires" not in attrs


def test_server_enforces_a_short_controller_session_without_cookie_lifetime(
    browser, controller, web_app, clock, h
):
    controller.state.settings = controller.state.settings.model_copy(
        update={"session_ttl_minutes": 6}
    )
    browser.signin()
    clock.advance(minutes=5)
    assert browser.get("/", headers={"X-UDCS-Poll": "1"}).status_code == 200
    clock.advance(minutes=1)  # the controller's expires_at, though never idle
    response = browser.get("/")
    assert response.status_code == 303
    assert response.headers["location"].startswith("/signin")
    assert len(web_app.state.store.expired(clock())) == 1  # left for the sweep's logout


def test_signout_revokes_controller_session(browser, web_app, controller, h):
    browser.signin()
    sid = browser.sid()
    token = h.token_of(web_app, sid)
    csrf = browser.page_csrf("/")
    response = browser.post("/signout", data={"csrf": csrf})
    assert response.status_code == 303
    assert response.headers["location"] == "/signin"
    attrs = h.cookie_attrs(h.set_cookies(response)[COOKIE])
    assert int(attrs["max-age"]) == 0 and "secure" in attrs
    assert h.controller_me(controller, token) == 401
    assert len(web_app.state.store) == 0
    assert browser.get("/").status_code == 303


def test_shutdown_logs_out_every_session(web_app, controller, h):
    with TestClient(web_app, base_url=PUBLIC, follow_redirects=False) as client:
        b = h.Browser(client)
        b.signin()
        token = h.token_of(web_app, b.sid())
        assert h.controller_me(controller, token) == 200
    assert h.controller_me(controller, token) == 401
    assert len(web_app.state.store) == 0


def test_wrong_password_and_rate_limit_messages(browser, controller):
    wrong = browser.signin(password="not-the-password")
    assert wrong.status_code == 401
    assert "Username or password is wrong." in wrong.text
    assert browser.sid() is None
    limit = controller.state.settings.login_attempts_per_minute
    last = wrong
    for _ in range(limit + 1):
        last = browser.signin(password="not-the-password")
    assert last.status_code == 429
    assert "Too many attempts. Wait a minute and try again." in last.text


# -- controller 401 and next= ------------------------------------------------------------


@pytest.mark.parametrize(
    ("hostile", "lands_on"),
    [
        ("//evil.test", "/"),
        ("/\\evil", "/"),
        ("https://evil.test", "/"),
        ("/jobs", "/jobs"),
    ],
)
def test_controller_401_drops_session_and_redirects_with_safe_next(
    browser, web_app, controller, hostile, lands_on, h
):
    browser.signin()
    sid = browser.sid()
    token = h.token_of(web_app, sid)
    # revoked elsewhere (e.g. an admin deactivated the user): the controller says 401
    with TestClient(controller, base_url="https://testserver") as direct:
        assert (
            direct.post(
                "/api/v1/auth/logout", headers={"Authorization": f"Bearer {token}"}
            ).status_code
            == 204
        )
    response = browser.get("/jobs")
    assert response.status_code == 303
    location = urlsplit(response.headers["location"])
    assert location.path == "/signin" and not location.netloc
    assert parse_qs(location.query) == {"next": ["/jobs"]}
    assert web_app.state.store.get(sid, web_app.state.clock(), touch=False) is None
    assert int(h.cookie_attrs(h.set_cookies(response)[COOKIE])["max-age"]) == 0

    # signing in again honours next= only when it is a same-site relative path
    again = browser.signin(next=hostile)
    assert again.status_code == 303
    assert again.headers["location"] == lands_on


def test_htmx_request_gets_hx_redirect_on_401(browser, web_app, controller, h):
    browser.signin()
    token = h.token_of(web_app, browser.sid())
    with TestClient(controller, base_url="https://testserver") as direct:
        direct.post("/api/v1/auth/logout", headers={"Authorization": f"Bearer {token}"})
    headers = {"HX-Request": "true", "HX-Current-URL": "https://portal.test/jobs?state=running"}
    response = browser.get("/jobs", headers=headers)
    assert response.status_code == 200
    assert response.headers["hx-redirect"] == "/signin?next=%2Fjobs%3Fstate%3Drunning"
    # without a usable HX-Current-URL the poll's own fragment URL is never used
    response = browser.get("/jobs", headers={"HX-Request": "true"})
    assert response.headers["hx-redirect"] == "/signin"


def test_unauthenticated_page_redirects_to_signin_with_next(browser):
    response = browser.get("/jobs?state=running")
    assert response.status_code == 303
    location = urlsplit(response.headers["location"])
    assert location.path == "/signin"
    assert parse_qs(location.query) == {"next": ["/jobs?state=running"]}


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("/jobs", "/jobs"),
        ("/jobs?state=running", "/jobs?state=running"),
        ("//evil.test", "/"),
        ("/\\evil", "/"),
        ("\\\\evil", "/"),
        ("https://evil.test", "/"),
        ("javascript:alert(1)", "/"),
        ("jobs", "/"),
        ("", "/"),
        (None, "/"),
        ("/jobs\r\nSet-Cookie: x=y", "/"),
        ("/\tevil", "/"),
        ("/" + "a" * 3000, "/"),
    ],
)
def test_safe_next(value, expected):
    assert safe_next(value) == expected


def test_session_poll_state_starts_empty_and_is_per_session(web_app, clock):
    store = web_app.state.store
    one = store.create("t1", {"id": "u1"}, clock() + timedelta(hours=1), clock())
    two = store.create("t2", {"id": "u2"}, clock() + timedelta(hours=1), clock())
    assert one.poll == {} and two.poll == {}
    one.poll["home-work"] = (2.0, "fp")
    assert two.poll == {}
    assert "fp" not in repr(one)
