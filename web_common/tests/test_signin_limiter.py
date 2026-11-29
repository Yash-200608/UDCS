"""The BFF's own sign-in limiter (review finding M2), and the controller's behind it.

Unless the controller trusts the BFF's X-Forwarded-For (`UDCS_TRUSTED_PROXIES`, W1), it
keys its login limiter on `<BFF IP>|<username>`: every browser looks like one client to
it, so an attacker exhausting attempts for a username locks that user out for everyone.
The BFF therefore also limits attempts itself, keyed on the browser's own TCP peer.

To test the BFF limiter in isolation, most tests replace the controller's limiter with a
permissive one; the last two keep the real one, with and without the BFF trusted.
"""

from __future__ import annotations

import html

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from udcs_controller.auth.models import AuthSession
from udcs_controller.config import Settings
from udcs_controller.core.ratelimit import RateLimiter
from udcs_web_common.settings import WebSettings

PUBLIC = "https://portal.test"
ATTACKER = ("203.0.113.66", 40000)
VICTIM = ("198.51.100.7", 40001)
TOO_MANY = "Too many attempts. Wait a minute and try again."
WRONG = "Username or password is wrong."


@pytest.fixture
def permissive_controller(controller):
    """The controller no longer limits logins, so only the BFF's limiter can."""
    controller.state.login_limiter = RateLimiter(100_000, 60)
    return controller


def browser_at(app, peer, h):
    return h.Browser(TestClient(app, base_url=PUBLIC, follow_redirects=False, client=peer))


def login_calls(recorder) -> int:
    return sum(1 for method, path, _ in recorder.requests if path.endswith("/auth/login"))


def test_settings_defaults():
    settings = WebSettings(controller_url="https://c.test", cookie_name="__Host-x")
    assert settings.signin_attempts_per_minute == 10
    assert settings.signin_failures_per_ip_per_minute == 30


def test_attacker_is_limited_per_username_without_reaching_the_controller(
    browser, web_app, permissive_controller, recorder, h
):
    attacker = browser_at(web_app, ATTACKER, h)
    for _ in range(10):
        assert attacker.signin("ada", "wrong-password-x").status_code == 401
    before = login_calls(recorder)
    refused = attacker.signin("ada", "wrong-password-x")
    assert refused.status_code == 429
    assert TOO_MANY in html.unescape(refused.text)
    assert login_calls(recorder) == before  # refused by the BFF, not sent on
    # the correct password is refused too while the window lasts (no oracle)
    assert attacker.signin("ada", h.PASSWORD).status_code == 429


def test_attacker_exhausting_ada_does_not_block_ada_from_another_ip(
    browser, web_app, permissive_controller, h
):
    attacker = browser_at(web_app, ATTACKER, h)
    for _ in range(11):
        attacker.signin("ada", "wrong-password-x")
    assert attacker.signin("ada", "wrong-password-x").status_code == 429
    victim = browser_at(web_app, VICTIM, h)
    response = victim.signin("ada", h.PASSWORD)
    assert response.status_code == 303, response.text
    assert victim.get("/").status_code == 200


def test_window_slides(browser, web_app, permissive_controller, clock, h):
    attacker = browser_at(web_app, ATTACKER, h)
    for _ in range(10):
        attacker.signin("ada", "wrong-password-x")
    assert attacker.signin("ada", "wrong-password-x").status_code == 429
    clock.advance(seconds=61)
    assert attacker.signin("ada", h.PASSWORD).status_code == 303


def test_username_is_normalised_like_the_controller(browser, web_app, permissive_controller, h):
    attacker = browser_at(web_app, ATTACKER, h)
    for name in ["ada", "ADA", " Ada ", "aDa"] * 3:  # 12 attempts on one bucket
        last = attacker.signin(name, "wrong-password-x")
    assert last.status_code == 429


def test_unknown_username_is_limited_exactly_like_a_real_one(
    browser, web_app, permissive_controller, h
):
    attacker = browser_at(web_app, ATTACKER, h)
    real = [attacker.signin("ada", "wrong-password-x") for _ in range(11)]
    ghost = [attacker.signin("no-such-user", "wrong-password-x") for _ in range(11)]
    assert [r.status_code for r in real] == [r.status_code for r in ghost] == [401] * 10 + [429]
    assert all(WRONG in html.unescape(r.text) for r in real[:10] + ghost[:10])


def test_username_spraying_hits_the_per_ip_limit(browser, web_app, permissive_controller, h):
    attacker = browser_at(web_app, ATTACKER, h)
    for i in range(30):
        assert attacker.signin(f"user{i}", "wrong-password-x").status_code == 401
    assert attacker.signin("user-new", "wrong-password-x").status_code == 429
    victim = browser_at(web_app, VICTIM, h)
    assert victim.signin("ada", h.PASSWORD).status_code == 303


def test_successful_signins_behind_one_address_do_not_use_up_the_per_ip_limit(
    make_web_app, web_settings, http_factory, permissive_controller, h
):
    """A classroom behind one NAT address signs in many different users at once; only
    failures count against the per-address window (successes are refunded)."""
    settings = web_settings.model_copy(update={"signin_failures_per_ip_per_minute": 3})
    app = make_web_app(settings, http_factory)
    results = []
    for username in ["ada", "admin"] * 3:  # six successes from one address, six browsers
        results.append(browser_at(app, ATTACKER, h).signin(username, h.PASSWORD).status_code)
    assert results == [303] * 6
    b = browser_at(app, ATTACKER, h)
    failures = [b.signin(f"user{i}", "wrong-password-x").status_code for i in range(4)]
    assert failures == [401, 401, 401, 429]


def test_limiter_counts_in_flight_attempts_before_they_finish():
    """An attempt counts against the per-address window as soon as it is allowed, so
    concurrent requests cannot all slip in before any failure is recorded."""
    from udcs_web_common.ratelimit import SigninLimiter

    limiter = SigninLimiter(per_user=10, per_ip=3, clock=lambda: 100.0)
    tickets = [limiter.allow("203.0.113.66", f"user{i}") for i in range(4)]
    assert [t is not None for t in tickets] == [True, True, True, False]
    limiter.succeeded(tickets[0])  # one of them turned out to be a real sign-in
    assert limiter.allow("203.0.113.66", "user9") is not None
    assert limiter.allow("203.0.113.66", "user10") is None


def test_limits_come_from_settings(
    make_web_app, web_settings, http_factory, permissive_controller, h
):
    settings = web_settings.model_copy(update={"signin_attempts_per_minute": 2})
    app = make_web_app(settings, http_factory)
    with TestClient(app, base_url=PUBLIC, follow_redirects=False, client=ATTACKER) as client:
        b = h.Browser(client)
        assert [b.signin("ada", "nope-nope-nope").status_code for _ in range(3)] == [
            401,
            401,
            429,
        ]


# -- the controller's own limiter, with and without trusting the BFF ------------------
#
# The BFF reaches the controller through an in-process TestClient. Its default peer
# address is the string "testclient", which is not an IP, and the controller never
# trusts a non-IP peer. So these tests give that transport a real address with
# Starlette's `client=` option (the same mechanism `browser_at` uses for browsers) and
# trust exactly that address, which is what an operator does with UDCS_TRUSTED_PROXIES.

BFF_PEER = ("192.0.2.10", 50000)  # TEST-NET-1: the BFF host as the controller sees it


@pytest.fixture
def bff_http_factory(controller, recorder):
    def _factory(settings: WebSettings):
        http = TestClient(controller, base_url=settings.controller_url + "/api/v1", client=BFF_PEER)
        http.event_hooks["request"] = [recorder]
        return http

    return _factory


def trust(controller, *networks: str) -> None:
    """Configure the controller as `UDCS_TRUSTED_PROXIES=<networks>` would (validated)."""
    current = controller.state.settings.model_dump()
    controller.state.settings = Settings(**{**current, "trusted_proxies": list(networks)})


def controller_session_ips(controller) -> list[str | None]:
    with controller.state.sessionmaker() as db:
        return [row.client_ip for row in db.scalars(select(AuthSession)).all()]


def exhaust_ada_at_the_controller(app, h) -> None:
    attacker = browser_at(app, ATTACKER, h)
    for _ in range(10):  # within the BFF's own limit, so every attempt reaches the controller
        assert attacker.signin("ada", "wrong-password-x").status_code == 401


def test_controller_lockout_is_per_browser_when_it_trusts_the_bff(
    make_web_app, web_settings, bff_http_factory, controller, h
):
    """With the BFF's address in the controller's trusted proxies, the controller keys
    its login limiter on the browser address the BFF forwards, so an attacker spending
    ada's budget from one address no longer locks ada out from another."""
    trust(controller, BFF_PEER[0])
    app = make_web_app(web_settings, bff_http_factory)
    exhaust_ada_at_the_controller(app, h)
    victim = browser_at(app, VICTIM, h)
    response = victim.signin("ada", h.PASSWORD)
    assert response.status_code == 303, response.text
    assert victim.get("/").status_code == 200
    # the controller recorded the browser's address, not the BFF's
    assert controller_session_ips(controller) == [VICTIM[0]]


def test_controller_lockout_remains_when_it_does_not_trust_the_bff(
    make_web_app, web_settings, bff_http_factory, controller, h
):
    """The default (UDCS_TRUSTED_PROXIES empty): every BFF sign-in is the BFF's address to
    the controller, so the lockout shared by all browsers is still there. This is the
    deployment step docs/guides/web-deployment.md asks operators to take."""
    app = make_web_app(web_settings, bff_http_factory)
    exhaust_ada_at_the_controller(app, h)
    victim = browser_at(app, VICTIM, h)
    response = victim.signin("ada", h.PASSWORD)
    assert response.status_code == 429
    assert TOO_MANY in html.unescape(response.text)
    assert controller_session_ips(controller) == []
