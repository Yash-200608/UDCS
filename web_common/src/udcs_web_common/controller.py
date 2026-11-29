"""The BFF's connection to the controller.

One `httpx.Client` per app, shared by every request: TLS verified against `ca_bundle`
or the system store, redirects never followed (a token must not travel to another
origin), no proxy or netrc from the environment, and no cookies: its cookie jar refuses
to store any cookie and to send any, so a `Set-Cookie` from the controller on one user's
call can never ride along on another user's. Each request builds its own `Api`
with the session's token and `send_token=True`, so the token travels per request and
is never stored in the shared client's headers.

A request hook adds two headers to every controller call made while serving a browser
request: `X-Request-ID` (this request's id, so one reference ties both logs together)
and `X-Forwarded-For` set to the browser's TCP peer. A client-supplied
`X-Forwarded-For` is never forwarded. The controller ignores the header unless the
BFF's address is in its `UDCS_TRUSTED_PROXIES` (W1).
"""

from __future__ import annotations

import contextvars
import ssl
from http.cookiejar import DefaultCookiePolicy

import httpx
from fastapi import Request

from udcs_client.api import Api
from udcs_shared.logs import request_id_var
from udcs_web_common.logging import get_logger
from udcs_web_common.sessions import current_session
from udcs_web_common.settings import WebSettings

logger = get_logger("udcs.web.controller")

API_PREFIX = "/api/v1"
RELOGIN_HINT = "sign in again"

# The browser's TCP peer for the request being served (set by security.WebMiddleware).
peer_var: contextvars.ContextVar[str | None] = contextvars.ContextVar("udcs_web_peer", default=None)


def default_http_factory(settings: WebSettings) -> httpx.Client:
    if settings.ca_bundle is not None:
        context = ssl.create_default_context(cafile=str(settings.ca_bundle))
    else:
        context = ssl.create_default_context()
    return httpx.Client(
        base_url=settings.controller_url + API_PREFIX,
        verify=context,
        follow_redirects=False,
        timeout=httpx.Timeout(30.0, connect=10.0),
        trust_env=False,
    )


def _forward_context(request: httpx.Request) -> None:
    request.headers.pop("X-Forwarded-For", None)
    request_id = request_id_var.get()
    if request_id:
        request.headers["X-Request-ID"] = request_id
    peer = peer_var.get()
    if peer:
        request.headers["X-Forwarded-For"] = peer


def prepare_http(http: httpx.Client) -> httpx.Client:
    """Never follow redirects, never keep or send cookies, and add the forwarding hook.
    The hook runs before any hooks the factory installed, so those see the final
    headers."""
    http.follow_redirects = False
    # An empty allow-list blocks every domain, both when a response sets a cookie
    # (set_ok) and when a request would carry one (return_ok). The jar starts empty.
    http.cookies.jar.clear()
    http.cookies.jar.set_policy(DefaultCookiePolicy(allowed_domains=[]))
    hooks = http.event_hooks.get("request", [])
    http.event_hooks["request"] = [_forward_context, *hooks]
    return http


def api_for_token(http: httpx.Client, token: str | None) -> Api:
    return Api(http, token=token, send_token=token is not None, relogin_hint=RELOGIN_HINT)


def api_for(request: Request) -> Api:
    """FastAPI dependency: an `Api` acting as the signed-in user, or a redirect to sign
    in. Blocking: use it from `def` endpoints (FastAPI runs those in a thread pool)."""
    session = current_session(request)
    return api_for_token(request.app.state.http, session.token)


def logout_quietly(http: httpx.Client, token: str, *, why: str) -> bool:
    """Best-effort `POST /auth/logout`. True if the controller confirmed the token is
    no longer valid. Network and HTTP failures are reported as False, not raised; the
    token is never logged."""
    confirmed = api_for_token(http, token).logout()
    if not confirmed:
        logger.warning("controller did not confirm logout (%s); the token may stay valid", why)
    return confirmed
