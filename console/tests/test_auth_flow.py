from __future__ import annotations

import re

from fastapi.testclient import TestClient

from udcs_console.settings import ConsoleSettings
from udcs_portal.app import create_portal_app
from udcs_portal.settings import PortalSettings

COOKIE = "__Host-udcs_console"


def test_console_refuses_student_and_logs_out_controller_session(
    browser, controller, issued_tokens, h
):
    response = browser.signin("sam")
    assert response.status_code == 403
    assert "This console is for UDCS administrators." in response.text
    assert browser.client.cookies.get(COOKIE) is None
    assert COOKIE not in response.headers.get("set-cookie", "").split(";")[0]
    assert len(issued_tokens) == 1  # the controller did issue one ...
    assert h.controller_me(controller, issued_tokens[0]) == 401  # ... and it is revoked now
    # no console session survives
    again = browser.get("/")
    assert again.status_code == 303
    assert again.headers["location"].startswith("/signin")


def test_console_refuses_researcher_too(browser, issued_tokens, h, controller):
    response = browser.signin("ada")
    assert response.status_code == 403
    assert h.controller_me(controller, issued_tokens[0]) == 401


def test_console_admin_signs_in(browser, controller, issued_tokens, h):
    page = browser.get("/signin")
    assert "Sign in to UDCS" in page.text
    assert "Operations console" in page.text

    response = browser.signin("root")
    assert response.status_code == 303
    assert response.headers["location"] == "/"
    assert browser.client.cookies.get(COOKIE)
    assert h.controller_me(controller, issued_tokens[0]) == 200

    home = browser.get("/")
    assert home.status_code == 200
    assert "Operations overview" in home.text
    assert "Fleet, approvals and audit arrive in W4." in home.text
    assert "campus network only" in home.text
    assert "Root" in home.text

    out = browser.post("/signout", data={"csrf": browser.csrf_from(home)})
    assert out.status_code == 303
    assert h.controller_me(controller, issued_tokens[0]) == 401


def test_console_wrong_password_and_rate_limit_messages(browser, controller):
    wrong = browser.signin("root", "nope-nope-nope")
    assert wrong.status_code == 401
    assert "Username or password is wrong." in wrong.text
    limit = controller.state.settings.login_attempts_per_minute
    last = wrong
    for _ in range(limit):
        last = browser.signin("root", "nope-nope-nope")
    assert last.status_code == 429
    assert "Too many attempts. Wait a minute and try again." in last.text


def test_console_rail_links_every_w4_page_and_marks_the_current_one(browser):
    browser.signin("root")
    html = browser.get("/").text
    rail = html.split('aria-label="Primary"', 1)[1].split("</nav>", 1)[0]
    assert re.findall(r'<a [^>]*href="([^"]+)"', rail) == [
        "/",
        "/nodes",
        "/approvals",
        "/jobs",
        "/packages",
        "/keys",
        "/users",
        "/audit",
    ]
    assert 'aria-disabled="true"' not in rail
    assert rail.count('aria-current="page"') == 1
    assert re.search(r'href="/" aria-current="page"', rail)


def test_console_stale_csrf_shows_fresh_signin_form(browser, issued_tokens, h):
    stale = browser.csrf_from(browser.get("/signin"))
    browser.client.cookies.clear()
    response = browser.post(
        "/signin", data={"csrf": stale, "username": "root", "password": h.PASSWORD}
    )
    assert response.status_code == 403
    assert "Your sign-in form expired. Try again." in response.text
    assert browser.csrf_from(response) != stale
    assert issued_tokens == []


def test_console_and_portal_cookies_are_distinct(console_app, http_factory, clock, tmp_path, h):
    assert ConsoleSettings.model_fields["cookie_name"].default == COOKIE
    assert PortalSettings.model_fields["cookie_name"].default == "__Host-udcs_portal"
    assert ConsoleSettings.model_fields["port"].default == 8602
    portal_settings = PortalSettings(
        controller_url=h.CONTROLLER,
        public_origin="https://portal.test",
        tmp_dir=tmp_path / "p",
        log_json=False,
    )
    portal_app = create_portal_app(portal_settings, http_factory=http_factory, clock=clock)
    with (
        TestClient(console_app, base_url=h.PUBLIC, follow_redirects=False) as c,
        TestClient(portal_app, base_url="https://portal.test", follow_redirects=False) as p,
    ):
        console, portal = h.Browser(c), h.Browser(p, "https://portal.test")
        assert console.signin("root").status_code == 303
        assert portal.signin("root").status_code == 303
        assert "__Host-udcs_console" in console.client.cookies
        assert "__Host-udcs_portal" not in console.client.cookies
        assert "__Host-udcs_portal" in portal.client.cookies
        assert "__Host-udcs_console" not in portal.client.cookies
        # a console cookie value is no use at the portal, and vice versa
        stolen = console.client.cookies.get(COOKIE)
        assert stolen is not None
        p.cookies.clear()
        p.cookies.set("__Host-udcs_portal", stolen, domain="portal.test")
        assert portal.get("/").status_code == 303
