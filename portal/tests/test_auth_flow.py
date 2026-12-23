from __future__ import annotations

import re

from fastapi import FastAPI

COOKIE = "__Host-udcs_portal"


def test_portal_signin_signout_round_trip(browser, controller, issued_tokens, h):
    page = browser.get("/signin")
    assert page.status_code == 200
    assert "<h1" in page.text and "Sign in to UDCS" in page.text
    assert "Research portal" in page.text
    assert 'autocomplete="username"' in page.text
    assert 'autocomplete="current-password"' in page.text

    response = browser.signin()
    assert response.status_code == 303
    assert response.headers["location"] == "/"
    assert browser.client.cookies.get(COOKIE)
    assert len(issued_tokens) == 1
    token = issued_tokens[0]
    assert h.controller_me(controller, token) == 200

    home = browser.get("/")
    assert home.status_code == 200
    assert "Right now" in home.text and "Ada" in home.text

    out = browser.post("/signout", data={"csrf": browser.csrf_from(home)})
    assert out.status_code == 303
    assert out.headers["location"] == "/signin"
    assert h.controller_me(controller, token) == 401  # revoked at the controller

    again = browser.get("/")
    assert again.status_code == 303
    assert again.headers["location"].startswith("/signin")


def test_portal_signin_page_redirects_when_already_signed_in(browser):
    assert browser.signin().status_code == 303
    response = browser.get("/signin")
    assert response.status_code == 303
    assert response.headers["location"] == "/"


def test_portal_wrong_password_message(browser, issued_tokens):
    response = browser.signin(password="not-the-password")
    assert response.status_code == 401
    assert "Username or password is wrong." in response.text
    assert 'role="alert"' in response.text
    assert browser.client.cookies.get(COOKIE) is None
    assert issued_tokens == []
    # the form is usable again, with the username kept and the password not echoed
    assert 'value="ada"' in response.text
    assert "not-the-password" not in response.text


def test_portal_rate_limited_message(browser, controller):
    limit = controller.state.settings.login_attempts_per_minute
    statuses = []
    last = None
    for _ in range(limit + 1):
        last = browser.signin(password="wrong-wrong-wrong")
        statuses.append(last.status_code)
    assert statuses[:limit] == [401] * limit
    assert statuses[-1] == 429
    assert last is not None
    assert "Too many attempts. Wait a minute and try again." in last.text


def test_portal_stale_csrf_shows_fresh_signin_form_and_creates_no_session(
    browser, issued_tokens, h
):
    page = browser.get("/signin")
    stale = browser.csrf_from(page)
    # the pre-session cookie is lost (cleared, or expired): the old token is now stale
    browser.client.cookies.clear()
    response = browser.post(
        "/signin", data={"csrf": stale, "username": "ada", "password": h.PASSWORD}
    )
    assert response.status_code == 403
    assert "Your sign-in form expired. Try again." in response.text
    assert browser.csrf_from(response) != stale  # a fresh token
    assert issued_tokens == []
    assert browser.client.cookies.get(COOKIE) is None
    # and the fresh form works
    data = {"csrf": browser.csrf_from(response), "username": "ada", "password": h.PASSWORD}
    assert browser.post("/signin", data=data).status_code == 303


def test_portal_shell_shows_display_name_not_token(browser, issued_tokens, caplog):
    browser.signin()
    home = browser.get("/")
    assert "Ada" in home.text and "researcher" in home.text
    assert "Sign out" in home.text
    token = issued_tokens[0]
    for response in browser.responses:
        blob = response.text + "".join(f"{k}: {v}\n" for k, v in response.headers.multi_items())
        assert "udcs_s_" not in blob
        assert token not in blob
    assert "udcs_s_" not in caplog.text
    assert token not in caplog.text


def test_portal_shell_nav_links(browser):
    browser.signin()
    html = browser.get("/").text
    nav = html.split('aria-label="Primary"', 1)[1].split("</nav>", 1)[0]
    assert re.findall(r'<a [^>]*href="([^"]+)"', nav) == [
        "/",
        "/jobs",
        "/pool/try",
        "/projects",
        "/data",
    ]
    for name in ("Home", "Jobs", "Try the pool", "Data", "Projects"):
        assert name in nav
    assert "Soon" not in nav  # W3: every destination is live
    assert 'aria-current="page"' in nav


def test_portal_pages_carry_csp_and_no_inline_style(browser):
    browser.signin()
    for path in ("/signin", "/", "/nope"):
        response = browser.get(path)
        assert "style-src 'self'" in response.headers["content-security-policy"]
        assert " style=" not in response.text
        assert "<script>" not in response.text


def test_portal_app_factory_returns_an_app(portal_app):
    assert isinstance(portal_app, FastAPI)


def test_portal_session_revoked_at_controller_redirects_to_signin(browser, controller):
    """Review focus 3: an admin deactivates the user elsewhere; the next page load asks
    the controller, gets 401, drops the BFF session and sends the user to sign in."""
    from udcs_controller.auth.models import User
    from udcs_controller.auth.service import revoke_user_sessions

    assert browser.signin().status_code == 303
    with controller.state.sessionmaker() as db:
        user = db.query(User).filter_by(username="ada").one()
        revoke_user_sessions(db, user.id, now=controller.state.clock())
        db.commit()

    response = browser.get("/")
    assert response.status_code == 303
    assert response.headers["location"].startswith("/signin")
    assert browser.get("/").headers["location"].startswith("/signin")  # BFF session gone
