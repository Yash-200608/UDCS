from __future__ import annotations

import re

REVOKE = re.compile(r'action="/keys/([0-9a-f-]{36})/revoke"')
SECRET = re.compile(r'id="enrollment-secret">([^<]+)<')
FORM = {"lab": "CS Lab B", "max_uses": "5", "ttl_minutes": "60", "note": "spring <b>term</b>"}


NONCE = re.compile(r'name="nonce" value="([^"]+)"')


def _create(browser, **over):
    page = browser.get("/keys")
    data = {"csrf": browser.csrf_from(page), "nonce": NONCE.search(page.text).group(1), **FORM}
    return browser.post("/keys", data={**data, **over})


def test_keys_empty_state_and_form(browser):
    browser.signin("root")
    page = browser.get("/keys")
    assert page.status_code == 200
    assert "No enrollment keys yet" in page.text
    assert "Create key" in page.text
    assert 'aria-current="page"' in page.text.split("</nav>", 1)[0]


def test_key_secret_is_shown_once_and_never_again(browser):
    browser.signin("root")
    created = _create(browser, auto_approve="1")
    assert created.status_code == 200
    assert created.headers["cache-control"] == "no-store"
    assert "it will not be shown again" in created.text
    secret = SECRET.search(created.text).group(1)
    assert len(secret) >= 20

    listing = browser.get("/keys")
    assert secret not in listing.text
    assert listing.headers["cache-control"] == "no-store"
    assert "CS Lab B" in listing.text
    assert "0 / 5" in listing.text
    assert "spring &lt;b&gt;term&lt;/b&gt;" in listing.text  # autoescaped
    # the secret is in no URL, cookie or redirect the browser saw
    assert all(secret not in str(r.url) for r in browser.responses)
    assert all(secret not in r.headers.get("location", "") for r in browser.responses)
    assert all(secret not in c for c in browser.client.cookies.values())
    assert secret not in browser.get("/audit").text


def test_key_create_validation_and_controller_refusal(browser):
    browser.signin("root")
    bad = _create(browser, max_uses="many")
    assert bad.status_code == 422
    assert "Enter a whole number." in bad.text
    refused = _create(browser, ttl_minutes="1")  # the controller requires at least 5
    assert refused.status_code == 422
    assert "HTTP 422" in refused.text
    assert "No enrollment keys yet" in browser.get("/keys").text


def test_key_revoke(browser):
    browser.signin("root")
    _create(browser)
    page = browser.get("/keys")
    key_id = REVOKE.search(page.text).group(1)
    done = browser.post(f"/keys/{key_id}/revoke", data={"csrf": browser.csrf_from(page)})
    assert done.status_code == 303
    assert done.headers["location"] == "/keys?done=revoked"
    after = browser.get(done.headers["location"])
    assert "Enrollment key revoked." in after.text
    assert REVOKE.search(after.text) is None  # no Revoke button left


def test_key_revoke_unknown_shows_controller_error(browser):
    browser.signin("root")
    page = browser.get("/keys")
    missing = "00000000-0000-0000-0000-000000000000"
    response = browser.post(f"/keys/{missing}/revoke", data={"csrf": browser.csrf_from(page)})
    assert response.status_code == 404
    assert "enrollment key not found" in response.text


def test_keys_post_needs_csrf(browser):
    browser.signin("root")
    response = browser.post("/keys", data={**FORM, "csrf": "wrong", "nonce": "x"})
    assert response.status_code == 403


def test_replayed_form_creates_no_second_key(browser):
    browser.signin("root")
    page = browser.get("/keys")
    data = {"csrf": browser.csrf_from(page), "nonce": NONCE.search(page.text).group(1), **FORM}
    first = browser.post("/keys", data=data)
    assert first.status_code == 200 and "it will not be shown again" in first.text
    again = browser.post("/keys", data=data)
    assert again.status_code == 409
    assert "This form was already submitted; no new key was created." in again.text
    assert SECRET.search(again.text) is None
    assert len(REVOKE.findall(browser.get("/keys").text)) == 1


def test_form_without_a_nonce_creates_nothing(browser):
    browser.signin("root")
    page = browser.get("/keys")
    response = browser.post("/keys", data={"csrf": browser.csrf_from(page), **FORM})
    assert response.status_code == 409
    assert "No enrollment keys yet" in browser.get("/keys").text


def test_key_status_shows_expired_and_revoked(browser, clock):
    from datetime import timedelta

    browser.signin("root")
    _create(browser, ttl_minutes="5")
    assert "<td>active</td>" in browser.get("/keys").text
    clock.now += timedelta(minutes=6)
    expired = browser.get("/keys")
    assert "<td>expired</td>" in expired.text
    key_id = REVOKE.search(expired.text).group(1)  # still revocable
    browser.post(f"/keys/{key_id}/revoke", data={"csrf": browser.csrf_from(expired)})
    after = browser.get("/keys")
    assert "<td>revoked</td>" in after.text and REVOKE.search(after.text) is None


def test_key_status_rules():
    from datetime import UTC, datetime

    from udcs_console.routes.access import _key_status

    now = datetime(2026, 1, 5, tzinfo=UTC)
    live = {"expires_at": "2026-01-06T00:00:00Z", "use_count": 1, "max_uses": 2}
    assert _key_status(live, now) == "active"
    assert _key_status({**live, "use_count": 2}, now) == "used up"
    assert _key_status({**live, "expires_at": "2026-01-04T00:00:00"}, now) == "expired"
    assert _key_status({**live, "revoked_at": "2026-01-04T00:00:00Z"}, now) == "revoked"


def test_key_revoke_with_a_bad_id_is_not_found(browser, monkeypatch):
    from udcs_console import admin_api

    browser.signin("root")
    page = browser.get("/keys")

    def boom(*args, **kwargs):
        raise AssertionError("the controller must not be called")

    monkeypatch.setattr(admin_api, "post", boom)
    response = browser.post("/keys/abc%3Fx=1/revoke", data={"csrf": browser.csrf_from(page)})
    assert response.status_code == 404
