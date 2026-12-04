"""The outermost layer of every web app: request id, host check, security headers,
access log and the last-resort 500 page.

It is a plain ASGI middleware (not `BaseHTTPMiddleware`) that wraps `send`, so the
headers land on every response: pages, redirects, static files, Starlette's own 404 and
405, and the 500 page it renders itself when an exception escapes everything else.
Starlette's `ServerErrorMiddleware` sits outside user middleware and would answer an
unhandled exception without these headers, so exceptions are caught here first.

Referrer-Policy is `same-origin`, not `no-referrer`: under `no-referrer` the Fetch
standard makes browsers send `Origin: null` on same-origin form POSTs (navigations),
which the Origin check in csrf.py must reject, so plain sign-in forms would fail.
`same-origin` still sends no referrer to any other origin.
"""

from __future__ import annotations

import time
import uuid
from urllib.parse import urlsplit

from starlette.datastructures import MutableHeaders
from starlette.requests import Request
from starlette.responses import PlainTextResponse, Response
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from udcs_shared.logs import request_id_var
from udcs_shared.urls import is_loopback_host
from udcs_web_common.controller import peer_var
from udcs_web_common.logging import get_logger
from udcs_web_common.pages import error_page
from udcs_web_common.settings import WebSettings

access_logger = get_logger("udcs.web.access")
error_logger = get_logger("udcs.web.errors")

CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; "
    "font-src 'self'; connect-src 'self'; frame-ancestors 'none'; form-action 'self'; "
    "base-uri 'none'; object-src 'none'"
)
SECURITY_HEADERS = {
    "Content-Security-Policy": CSP,
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "same-origin",
    "X-Frame-Options": "DENY",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
}
HSTS = "max-age=31536000"
NO_STORE = "no-store"
IMMUTABLE = "public, max-age=31536000, immutable"
STATIC_PREFIX = "/static/"


def apply_security_headers(headers: MutableHeaders, *, tls: bool, static: bool) -> None:
    for name, value in SECURITY_HEADERS.items():
        headers[name] = value
    if tls:
        headers["Strict-Transport-Security"] = HSTS
    # Only the static route may choose its own caching; everything else is no-store
    # (pages carry personal data and CSRF tokens).
    if not (static and "cache-control" in headers):
        headers["Cache-Control"] = NO_STORE


_HOST_REFUSED = frozenset("?#/\\@")


def host_allowed(host_header: str | None, settings: WebSettings) -> bool:
    """Host must name this app: public_origin's host[:port], or a loopback name when
    there is no public origin (blocks DNS rebinding against a loopback bind). A Host
    carrying URL syntax (? # / \\ @) or whitespace is refused before it is parsed, so no
    parser can read a different host out of it."""
    if not host_header:
        return False
    if any(c in _HOST_REFUSED or c.isspace() for c in host_header):
        return False
    try:
        parts = urlsplit("//" + host_header)
        port = parts.port
    except ValueError:
        return False
    hostname = parts.hostname
    if not hostname or parts.username is not None or parts.path:
        return False
    if settings.public_origin:
        public = urlsplit(settings.public_origin)
        default = 443 if public.scheme == "https" else 80
        return hostname == public.hostname and (port or default) == (public.port or default)
    return is_loopback_host(hostname)


SETUP_PATH = "/setup"


def setup_host_allowed(
    path: str, peer: str | None, host_header: str | None, settings: WebSettings
) -> bool:
    """The one exception to the single public origin: the first-run setup page (and the
    static files it loads) for a browser on the server itself, addressed by a loopback
    name on this app's port. Only when the app enables it (the console under the server
    MSI), and only for a loopback TCP peer."""
    if not settings.setup_route_enabled or not peer or not is_loopback_host(peer):
        return False
    if path != SETUP_PATH and not path.startswith(STATIC_PREFIX):
        return False
    if not host_header or any(c in _HOST_REFUSED or c.isspace() for c in host_header):
        return False
    try:
        parts = urlsplit("//" + host_header)
        port = parts.port
    except ValueError:
        return False
    if parts.username is not None or parts.path or not parts.hostname:
        return False
    return is_loopback_host(parts.hostname) and port == settings.port


def _route_path(scope: Scope) -> str:
    route = scope.get("route")
    return getattr(route, "path", None) or "<unmatched>"


def _header(scope: Scope, name: bytes) -> str | None:
    for key, value in scope.get("headers") or ():
        if key == name:
            return value.decode("latin-1")
    return None


class WebMiddleware:
    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        settings: WebSettings = scope["app"].state.settings
        request_id = uuid.uuid4().hex  # never taken from the browser
        client = scope.get("client")
        id_token = request_id_var.set(request_id)
        peer_token = peer_var.set(client[0] if client else None)
        tls = scope.get("scheme") == "https"
        static = scope["path"].startswith(STATIC_PREFIX)
        started = time.perf_counter()
        state = {"status": 500, "started": False}

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                state["started"] = True
                state["status"] = message["status"]
                headers = MutableHeaders(scope=message)
                apply_security_headers(headers, tls=tls, static=static)
                headers["X-Request-ID"] = request_id
            await send(message)

        try:
            host = _header(scope, b"host")
            if host_allowed(host, settings) or setup_host_allowed(
                scope["path"], client[0] if client else None, host, settings
            ):
                await self.app(scope, receive, send_with_headers)
            else:
                response = self._page(
                    scope, 400, "Wrong address", "This address isn't served here."
                )
                await response(scope, receive, send_with_headers)
        except Exception:
            error_logger.exception("unhandled error", extra={"route": _route_path(scope)})
            if not state["started"]:
                response = self._page(
                    scope,
                    500,
                    "Something went wrong",
                    "UDCS hit an unexpected error. If it keeps happening, "
                    "quote the reference below.",
                )
                await response(scope, receive, send_with_headers)
            # If the response had already started, nothing more can be sent; it is logged.
        finally:
            access_logger.info(
                "request",
                extra={
                    "method": scope.get("method"),
                    "route": _route_path(scope),
                    "status": state["status"],
                    "duration_ms": round((time.perf_counter() - started) * 1000, 2),
                    "request_id": request_id,
                },
            )
            peer_var.reset(peer_token)
            request_id_var.reset(id_token)

    @staticmethod
    def _page(scope: Scope, status: int, title: str, message: str) -> Response:
        """An error page that needs no session or CSRF state (the code that failed may
        be exactly that). Falls back to plain text if the templates themselves fail."""
        try:
            return error_page(
                Request(scope), status_code=status, title=title, message=message, forms=False
            )
        except Exception:
            error_logger.exception("error page failed to render")
            return PlainTextResponse(
                f"{title}. Reference: {request_id_var.get()}", status_code=status
            )
