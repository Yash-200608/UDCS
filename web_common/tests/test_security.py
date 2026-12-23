"""CSRF and origin checks, security headers, static caching, error pages, the controller
client's forwarded headers, the host check, redaction and settings validation."""

from __future__ import annotations

import html
import logging
import re

import httpx
import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from udcs_web_common.logging import RedactingFilter, redact
from udcs_web_common.settings import WebSettings

COOKIE = "__Host-udcs_test"
PUBLIC = "https://portal.test"

CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; "
    "font-src 'self'; connect-src 'self'; frame-ancestors 'none'; form-action 'self'; "
    "base-uri 'none'; object-src 'none'"
)


def signed_in(browser) -> str:
    """Sign in and return the session's CSRF token."""
    assert browser.signin().status_code == 303
    return browser.page_csrf("/")


# -- CSRF and origin ---------------------------------------------------------------------


def test_post_with_valid_csrf_and_origin_is_accepted(browser, h):
    csrf = signed_in(browser)
    response = browser.post("/echo", data={"csrf": csrf, "value": "hello"})
    assert response.status_code == 200, response.text
    assert h.ECHOED == ["hello"]


def test_csrf_header_is_accepted_for_htmx(browser, h):
    csrf = signed_in(browser)
    response = browser.post("/echo", data={"value": "hx"}, headers={"X-CSRF-Token": csrf})
    assert response.status_code == 200
    assert h.ECHOED == ["hx"]


def test_post_without_csrf_is_403_and_has_no_effect(browser, h):
    signed_in(browser)
    response = browser.post("/echo", data={"value": "nope"})
    assert response.status_code == 403
    assert h.ECHOED == []
    wrong = browser.post("/echo", data={"csrf": "x" * 43, "value": "nope"})
    assert wrong.status_code == 403
    non_ascii = browser.post(
        "/echo", data={"value": "nope"}, headers={"X-CSRF-Token": ("é" * 10).encode("latin-1")}
    )
    assert non_ascii.status_code == 403
    assert h.ECHOED == []


def test_post_with_foreign_origin_is_403(browser, h):
    csrf = signed_in(browser)
    for origin in ("https://evil.test", "null", "http://portal.test", "https://portal.test:8443"):
        response = browser.post(
            "/echo", data={"csrf": csrf, "value": "x"}, headers={"Origin": origin}
        )
        assert response.status_code == 403, origin
    missing = browser.post("/echo", same_origin=False, data={"csrf": csrf, "value": "x"})
    assert missing.status_code == 403
    assert h.ECHOED == []


def test_post_with_cross_site_fetch_metadata_is_403(browser, h):
    csrf = signed_in(browser)
    for site in ("cross-site", "same-site"):
        response = browser.post(
            "/echo", data={"csrf": csrf, "value": "x"}, headers={"Sec-Fetch-Site": site}
        )
        assert response.status_code == 403, site
    ok = browser.post(
        "/echo", data={"csrf": csrf, "value": "y"}, headers={"Sec-Fetch-Site": "none"}
    )
    assert ok.status_code == 200
    assert h.ECHOED == ["y"]


def second_browser(web_app, h):
    """Another browser (its own cookie jar) on the same app; the lifespan is already
    running under the `browser` fixture."""
    return h.Browser(TestClient(web_app, base_url=PUBLIC, follow_redirects=False))


def test_csrf_token_is_bound_to_its_session(browser, web_app, h):
    other = second_browser(web_app, h)
    csrf_a = signed_in(browser)
    signed_in(other)
    response = other.post("/echo", data={"csrf": csrf_a, "value": "x"})
    assert response.status_code == 403
    assert h.ECHOED == []


def test_stale_signin_token_is_rejected_without_creating_session(browser, web_app, clock, h):
    page = browser.get("/signin")
    csrf = browser.csrf_from(page)
    clock.advance(minutes=11)  # the pre-session token lives 10 minutes
    data = {"csrf": csrf, "username": "ada", "password": h.PASSWORD}
    response = browser.post("/signin", data=data)
    assert response.status_code == 403
    assert len(web_app.state.store) == 0
    assert COOKIE not in h.set_cookies(response)
    # the 403 page carries a fresh form (new pre-session token) the user can submit
    fresh = browser.csrf_from(response)
    assert fresh != csrf
    ok = browser.post("/signin", data={**data, "csrf": fresh})
    assert ok.status_code == 303
    assert len(web_app.state.store) == 1


def test_replayed_signin_form_is_rejected_without_a_second_session(browser, web_app, h):
    page = browser.get("/signin")
    data = {"csrf": browser.csrf_from(page), "username": "ada", "password": h.PASSWORD}
    assert browser.post("/signin", data=data).status_code == 303
    replay = browser.post("/signin", data=data)
    assert replay.status_code == 403
    assert len(web_app.state.store) == 1


def test_signin_token_from_another_browser_is_rejected(browser, web_app, h):
    other = second_browser(web_app, h)
    token_a = browser.csrf_from(browser.get("/signin"))
    other.get("/signin")
    data = {"csrf": token_a, "username": "ada", "password": h.PASSWORD}
    assert other.post("/signin", data=data).status_code == 403
    assert len(web_app.state.store) == 0


def test_loopback_origin_is_the_request_origin(make_web_app, http_factory, tmp_path, h):
    settings = WebSettings(
        controller_url=h.CONTROLLER, cookie_name=COOKIE, tmp_dir=tmp_path, log_json=False
    )
    app = make_web_app(settings, http_factory)
    base = "https://127.0.0.1:8601"
    with TestClient(app, base_url=base, follow_redirects=False) as client:
        b = h.Browser(client, origin=base)
        csrf = signed_in(b)
        assert b.post("/echo", data={"csrf": csrf, "value": "ok"}).status_code == 200
        evil = b.post("/echo", data={"csrf": csrf, "value": "x"}, headers={"Origin": PUBLIC})
        assert evil.status_code == 403
    assert h.ECHOED == ["ok"]


def test_unexpected_host_header_is_refused(browser, make_web_app, http_factory, tmp_path, h):
    response = browser.get("/signin", headers={"Host": "rebind.evil.test"})
    assert response.status_code == 400
    settings = WebSettings(
        controller_url=h.CONTROLLER, cookie_name=COOKIE, tmp_dir=tmp_path, log_json=False
    )
    app = make_web_app(settings, http_factory)
    with TestClient(app, base_url="http://localhost:8601") as client:
        assert client.get("/signin").status_code == 200
        assert client.get("/signin", headers={"Host": "evil.test"}).status_code == 400


# -- headers and error pages -------------------------------------------------------------


def assert_security_headers(response: httpx.Response, *, cache: str = "no-store") -> None:
    headers = response.headers
    assert headers["content-security-policy"] == CSP
    assert headers["x-content-type-options"] == "nosniff"
    assert headers["referrer-policy"] == "same-origin"
    assert headers["x-frame-options"] == "DENY"
    assert headers["cross-origin-opener-policy"] == "same-origin"
    assert headers["cross-origin-resource-policy"] == "same-origin"
    assert "camera=()" in headers["permissions-policy"]
    assert headers["strict-transport-security"] == "max-age=31536000"
    assert headers["cache-control"] == cache
    assert re.fullmatch(r"[0-9a-f]{32}", headers["x-request-id"])
    assert "server" not in headers


def test_security_headers_on_200_404_and_500(browser):
    ok = browser.get("/signin")
    assert ok.status_code == 200
    assert_security_headers(ok)
    missing = browser.get("/nope")
    assert missing.status_code == 404
    assert "Not found" in missing.text
    assert_security_headers(missing)
    boom = browser.get("/boom")
    assert boom.status_code == 500
    assert_security_headers(boom)
    text = html.unescape(boom.text)
    assert f"Reference: {boom.headers['x-request-id']}" in text
    assert "Traceback" not in text and "kaboom" not in text
    method = browser.client.put("/signin")
    assert method.status_code == 405
    assert_security_headers(method)
    forbidden = browser.post("/echo", data={"value": "x"})
    assert forbidden.status_code == 403
    assert_security_headers(forbidden)


def test_invalid_form_is_400_and_never_echoes_input(browser, web_app):
    csrf = browser.csrf_from(browser.get("/signin"))
    response = browser.post("/signin", data={"csrf": csrf, "password": "hunter2-secret-pw"})
    assert response.status_code == 400
    assert "hunter2-secret-pw" not in response.text
    assert_security_headers(response)
    assert len(web_app.state.store) == 0


def test_no_hsts_over_plain_http(make_web_app, http_factory, tmp_path, h):
    settings = WebSettings(
        controller_url=h.CONTROLLER, cookie_name=COOKIE, tmp_dir=tmp_path, log_json=False
    )
    app = make_web_app(settings, http_factory)
    with TestClient(app, base_url="http://127.0.0.1:8601") as client:
        response = client.get("/signin")
    assert response.status_code == 200
    assert "strict-transport-security" not in response.headers
    assert response.headers["content-security-policy"] == CSP


def test_static_assets_are_immutable_and_pages_are_no_store(browser, web_app):
    assets = web_app.state.assets
    for name, content_type in (
        ("tokens.css", "text/css; charset=utf-8"),
        ("base.css", "text/css; charset=utf-8"),
        ("vendor/htmx.min.js", "text/javascript; charset=utf-8"),
        ("icons.svg", "image/svg+xml"),
    ):
        response = browser.get(assets.url(name))
        assert response.status_code == 200, name
        assert response.headers["content-type"] == content_type
        assert_security_headers(response, cache="public, max-age=31536000, immutable")
    font = browser.get("/static/fonts/inter-400.woff2")  # unhashed name, from tokens.css url()
    assert font.status_code == 200
    assert font.headers["content-type"] == "font/woff2"
    assert font.headers["cache-control"] == "public, max-age=86400"
    page = browser.get("/signin")
    assert page.headers["cache-control"] == "no-store"
    assert page.headers["content-type"] == "text/html; charset=utf-8"


@pytest.mark.parametrize(
    "path",
    [
        "/static/../pyproject.toml",
        "/static/%2e%2e/%2e%2e/pyproject.toml",
        "/static/..%5c..%5cpyproject.toml",
        "/static/vendor/VENDORED.md",
        "/static/nope.css",
        "/static/",
    ],
)
def test_static_refuses_anything_not_in_the_asset_map(browser, path):
    response = browser.get(path)
    assert response.status_code == 404
    assert response.headers["cache-control"] == "no-store"


def test_pages_link_hashed_css(browser, web_app):
    text = browser.get("/signin").text
    assert web_app.state.assets.url("tokens.css") in text
    assert web_app.state.assets.url("base.css") in text
    assert "style=" not in text and "<script>" not in text


def test_controller_unreachable_shows_friendly_page_with_reference(
    make_web_app, web_settings, h, caplog
):
    def refuse(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("certificate verify failed", request=request)

    def factory(settings: WebSettings) -> httpx.Client:
        return httpx.Client(
            base_url=settings.controller_url + "/api/v1", transport=httpx.MockTransport(refuse)
        )

    app = make_web_app(web_settings, factory)
    with TestClient(app, base_url=PUBLIC, follow_redirects=False) as client:
        b = h.Browser(client)
        response = b.signin()
        assert response.status_code == 503
        text = html.unescape(response.text)
        assert "Can't reach UDCS right now" in text
        assert f"Reference: {response.headers['x-request-id']}" in text
        assert "Traceback" not in text and "certificate" not in text
        assert_security_headers(response)
        assert len(app.state.store) == 0


def test_controller_requests_carry_request_id_and_peer_not_client_xff(browser, recorder):
    browser.signin()
    recorder.requests.clear()
    response = browser.get("/", headers={"X-Forwarded-For": "6.6.6.6", "X-Request-ID": "mine"})
    assert response.status_code == 200
    (method, path, headers), *_ = recorder.requests
    assert (method, path) == ("GET", "/api/v1/auth/me")
    assert headers["x-request-id"] == response.headers["x-request-id"] != "mine"
    assert headers["x-forwarded-for"] == "testclient"
    assert headers["authorization"].startswith("Bearer udcs_s_")


@pytest.mark.parametrize(
    ("status", "words"),
    [
        (403, "You don't have access to this"),
        (404, "Not found"),
        (409, "controller said no"),
        (429, "Too many requests"),
    ],
)
def test_controller_errors_map_to_pages(browser, status, words):
    browser.signin()
    response = browser.get(f"/controller-error/{status}")
    assert response.status_code == status
    text = html.unescape(response.text)
    assert words in text
    assert f"Reference: {response.headers['x-request-id']}" in text
    assert_security_headers(response)


# -- redaction ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "secret",
    [
        "udcs_s_AbC-123_xyz",
        "udcs_e_enrolSecret_99",
        "Bearer some.opaque-token",
        "bearer lowercase_token",
    ],
)
def test_redact(secret):
    out = redact(f"before {secret} after")
    assert out.startswith("before ") and out.endswith(" after")
    assert "[redacted]" in out
    assert secret.split()[-1] not in out


def test_redacting_filter_covers_args_and_exceptions(caplog):
    logger = logging.getLogger("udcs.web.test-redaction")
    logger.addFilter(RedactingFilter())
    caplog.set_level(logging.INFO)
    logger.info("token %s", "udcs_s_argtoken")
    try:
        raise ValueError("udcs_s_inexception")
    except ValueError:
        logger.exception("failed")
    texts = [r.getMessage() + (r.exc_text or "") for r in caplog.records]
    assert all("udcs_s_" not in t for t in texts)
    assert any("Traceback" in t and "[redacted]" in t for t in texts)
    assert "udcs_s_" not in caplog.text


# -- settings ----------------------------------------------------------------------------


def test_settings_defaults_and_validation(tmp_path):
    s = WebSettings(controller_url="https://c.test/", cookie_name=COOKIE, tmp_dir=tmp_path)
    assert s.host == "127.0.0.1" and s.idle_minutes == 30 and s.max_sessions == 2000
    assert s.max_concurrent_transfers == 4 and s.log_json is True
    assert s.controller_url == "https://c.test"
    for bad in (
        {"cookie_name": "udcs_portal"},
        {"cookie_name": "__Host-bad name"},
        {"idle_minutes": 4},
        {"idle_minutes": 481},
        {"controller_url": "http://c.test"},
        {"controller_url": "https://c.test/api?x=1"},
        {"public_origin": "https://portal.test/path"},
        {"public_origin": "portal.test"},
    ):
        with pytest.raises(ValidationError):
            WebSettings(
                **{"controller_url": "https://c.test", "cookie_name": COOKIE, "tmp_dir": tmp_path}
                | bad
            )
    local = WebSettings(
        controller_url="http://127.0.0.1:8443", cookie_name=COOKIE, tmp_dir=tmp_path
    )
    assert local.controller_url == "http://127.0.0.1:8443"
    norm = WebSettings(
        controller_url="https://c.test",
        public_origin="HTTPS://Portal.Test:443",
        cookie_name=COOKIE,
        tmp_dir=tmp_path,
    )
    assert norm.public_origin == "https://portal.test"
