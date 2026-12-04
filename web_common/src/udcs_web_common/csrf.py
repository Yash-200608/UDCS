"""CSRF defence for every state-changing request.

Three independent checks, all of which must pass for any method other than GET, HEAD
and OPTIONS:

1. `Origin` must be present and equal the app's origin: `public_origin`, or on a
   loopback bind without one, the request's own scheme://host (the host check in
   security.py has already limited Host to loopback names).
2. `Sec-Fetch-Site`, when the browser sends it, must be `same-origin` or `none`.
3. A synchronizer token, in the `X-CSRF-Token` header (htmx, fetch, JSON, multipart) or,
   for `application/x-www-form-urlencoded` bodies only, the form field `csrf`:
   - with a session, it must equal `session.csrf` (random per session);
   - without one (the sign-in form), it must be the HMAC of the nonce in the short-lived
     `<cookie_name>_pre` cookie, under a per-process key, and the nonce must be younger
     than `PRE_TTL`. Nothing is stored server-side for anonymous visitors.

Placement: this is an app-wide FastAPI dependency (`FastAPI(dependencies=[...])`), not
middleware, so it shares the endpoint's `Request` object. It does NOT run before the
body is read: for a route with `Form()` parameters FastAPI parses the form first (with
the app's FORM_LIMITS, under the app-wide body limit, see app.py) and only then solves
dependencies, so the parse of an unauthenticated body is bounded by those limits, not by
this check. For a route without `Form()` parameters this dependency is the only reader:
it parses a urlencoded body (same FORM_LIMITS; cached on the Request) and never parses
multipart, so an unauthenticated upload is refused before any of it is read or spooled.
A `BaseHTTPMiddleware` would get a different `Request`, have to buffer and replay the
body, and would break streamed uploads later. `create_web_app` refuses any route that is
not an `APIRoute`, so no route can bypass the dependency.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
from datetime import UTC, datetime, timedelta

from fastapi import Request
from starlette.responses import Response

from udcs_shared.urls import is_loopback_host
from udcs_web_common.logging import get_logger
from udcs_web_common.sessions import get_session, set_host_cookie
from udcs_web_common.settings import normal_origin

logger = get_logger("udcs.web.csrf")

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
FORM_FIELD = "csrf"
HEADER = "x-csrf-token"
PRE_TTL = timedelta(minutes=10)
URLENCODED = "application/x-www-form-urlencoded"
# App-wide form parsing limits (FastAPI `form_limits`, and this module's own parse): no
# file parts (an upload route must declare its own limits), few and small fields.
FORM_LIMITS = {"max_files": 0, "max_fields": 50, "max_part_size": 16 * 1024}


def token_in_body(endpoint):
    """Mark a route whose body is multipart: the app-wide dependency never parses
    multipart, so for such an endpoint it checks Origin (and an `X-CSRF-Token` header if
    one is sent) and leaves the token field to the endpoint, which MUST call
    `token_valid` on it before any side effect. Everything else keeps the full check."""
    endpoint.csrf_token_in_body = True
    return endpoint


class CsrfRejected(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason  # for the log line only; never shown to the browser


# -- origin ------------------------------------------------------------------------------


def request_origin(request: Request) -> str:
    """scheme://host[:port] this request was addressed to (Host header, normalised)."""
    host = request.headers.get("host", "")
    return normal_origin(f"{request.url.scheme}://{host}") or ""


def expected_origin(request: Request) -> str | None:
    from udcs_web_common.security import SETUP_PATH, setup_host_allowed  # import cycle

    settings = request.app.state.settings
    peer = request.client.host if request.client else None
    if request.url.path == SETUP_PATH and setup_host_allowed(
        SETUP_PATH, peer, request.headers.get("host"), settings
    ):
        return request_origin(request)
    if settings.public_origin:
        return settings.public_origin
    if is_loopback_host(settings.host):
        return request_origin(request)
    return None  # misconfigured (serve() refuses this); fail closed


def check_origin(request: Request) -> None:
    expected = expected_origin(request)
    given = request.headers.get("origin")
    if not expected or given is None or given == "null":
        raise CsrfRejected("missing or opaque Origin")
    if normal_origin(given) != expected:
        raise CsrfRejected("foreign Origin")
    site = request.headers.get("sec-fetch-site")
    if site is not None and site not in ("same-origin", "none"):
        raise CsrfRejected("cross-site Sec-Fetch-Site")


# -- tokens ------------------------------------------------------------------------------


def _same(given: str, expected: str) -> bool:
    if not given.isascii():
        return False
    return hmac.compare_digest(given.encode(), expected.encode())


def _pre_token(key: bytes, nonce: str) -> str:
    mac = hmac.new(key, nonce.encode(), hashlib.sha256).digest()
    return base64.urlsafe_b64encode(mac).rstrip(b"=").decode()


def _pre_issued(nonce: str) -> datetime | None:
    stamp, _, rand = nonce.partition(".")
    if not rand or not stamp.isdigit() or len(stamp) > 12:
        return None
    try:
        return datetime.fromtimestamp(int(stamp), UTC)
    except (OverflowError, OSError, ValueError):
        return None


def pre_token_for(request: Request) -> tuple[str, str | None]:
    """(form token, new nonce to set as the pre cookie, or None to keep the current one).

    A still-fresh pre cookie (less than half its lifetime used) is reused, so two
    sign-in tabs opened in a row do not invalidate each other's forms.
    """
    app = request.app
    now = app.state.clock()
    current = request.cookies.get(app.state.settings.pre_cookie_name)
    if current:
        issued = _pre_issued(current)
        if issued is not None and timedelta(0) <= now - issued < PRE_TTL / 2:
            return _pre_token(app.state.csrf_key, current), None
    nonce = f"{int(now.timestamp())}.{secrets.token_urlsafe(24)}"
    return _pre_token(app.state.csrf_key, nonce), nonce


def set_pre_cookie(request: Request, response: Response, nonce: str) -> None:
    set_host_cookie(
        response,
        request.app.state.settings.pre_cookie_name,
        nonce,
        max_age=int(PRE_TTL.total_seconds()),
    )


def _pre_valid(request: Request, given: str) -> bool:
    app = request.app
    nonce = request.cookies.get(app.state.settings.pre_cookie_name)
    if not nonce:
        return False
    issued = _pre_issued(nonce)
    if issued is None:
        return False
    age = app.state.clock() - issued
    if not timedelta(0) <= age < PRE_TTL:
        return False
    return _same(given, _pre_token(app.state.csrf_key, nonce))


def token_valid(request: Request, given: str | None) -> bool:
    if not given:
        return False
    session = get_session(request)
    if session is not None:
        return _same(given, session.csrf)
    return _pre_valid(request, given)


def _media_type(request: Request) -> str:
    return request.headers.get("content-type", "").split(";", 1)[0].strip().lower()


async def _submitted_token(request: Request) -> str | None:
    header = request.headers.get(HEADER)
    if header is not None:
        return header
    # The form field is accepted only from a urlencoded body: never parse multipart (or
    # anything else) here, since that could read and spool an unauthenticated upload.
    if _media_type(request) != URLENCODED:
        return None
    form = await request.form(**FORM_LIMITS)  # cached on this Request
    value = form.get(FORM_FIELD)
    return value if isinstance(value, str) else None


async def csrf_protect(request: Request) -> None:
    """App-wide dependency. Raises CsrfRejected (→ 403 page) before any side effect."""
    if request.method in SAFE_METHODS:
        return
    try:
        check_origin(request)
        if (
            getattr(request.scope.get("endpoint"), "csrf_token_in_body", False)
            and HEADER not in request.headers
        ):
            return  # the endpoint reads the multipart `csrf` field itself
        if not token_valid(request, await _submitted_token(request)):
            raise CsrfRejected("missing or wrong token")
    except CsrfRejected as exc:
        logger.warning("csrf check failed: %s", exc.reason, extra={"method": request.method})
        raise
