"""`create_web_app`: the FastAPI factory both web apps build on.

Layers, outermost first:

1. `security.WebMiddleware`: request id, host check, security headers on every
   response, access log, last-resort 500 page.
2. Starlette's `RequestBodyLimitMiddleware` (BODY_LIMIT bytes, app-wide). It sits
   inside (1) so that its 413 carries the security headers; FastAPI's own
   `FastAPI(max_body_size=...)` would sit outside every user middleware and answer a
   declared-oversized request with a bare 413. A declared Content-Length over the
   limit is refused before a byte is read; a chunked body is cut off at the limit.
   Per-route override for an upload route: `@router.post(path, max_body_size=N)`
   (FastAPI's route option; the nested limiter raises the active limit for that route
   only). Every route without one keeps BODY_LIMIT.
3. Starlette's exception middleware with the handlers from errors.py (controller errors,
   sign-in redirects, CSRF refusals, 404/405/400): inside (1), so they get the headers.
4. Form parsing, bounded app-wide by FORM_LIMITS (`FastAPI(form_limits=...)`): no
   file parts at all (an upload route must opt in with its own `form_limits`), few
   fields, small fields. FastAPI parses a route's `Form()` body BEFORE dependencies
   run, so these limits, not the CSRF check, are what bound that parse.
5. The app-wide `csrf_protect` dependency, which runs before every endpoint. The
   session is loaded lazily (`sessions.get_session`, cached per request) by whichever
   of CSRF, `current_session`, `api_for` or `render` needs it first.

`app.state`: settings, store, http (shared controller client), templates (a
`jinja2.Environment`), assets, clock, signin_limiter (ratelimit.py), csrf_key
(per-process HMAC key for sign-in form tokens) and csrf_failure (optional page hook).
"""

from __future__ import annotations

import asyncio
import contextlib
import secrets
import time
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
from fastapi import APIRouter, Depends, FastAPI, Request
from fastapi.routing import APIRoute, iter_route_contexts
from starlette.middleware.body_limit import RequestBodyLimitMiddleware
from starlette.responses import FileResponse, Response

from udcs_web_common.assets import AssetMap
from udcs_web_common.controller import default_http_factory, logout_quietly, prepare_http
from udcs_web_common.csrf import FORM_LIMITS, SAFE_METHODS, csrf_protect
from udcs_web_common.errors import install_error_handlers
from udcs_web_common.logging import get_logger
from udcs_web_common.pages import build_environment, error_page
from udcs_web_common.ratelimit import SigninLimiter
from udcs_web_common.security import IMMUTABLE, WebMiddleware
from udcs_web_common.sessions import Session, SessionStore
from udcs_web_common.settings import WebSettings

logger = get_logger("udcs.web.app")

STATIC_DIR = Path(__file__).resolve().parent / "static"
SWEEP_INTERVAL_S = 60.0
# Largest request body any route accepts unless it declares its own `max_body_size`.
# W0 forms (sign-in, sign-out) are well under 1 KiB.
BODY_LIMIT = 64 * 1024
# Unhashed names exist only for url() references inside CSS (the fonts): cacheable,
# but not forever, since their content can change under the same name.
UNHASHED_CACHE = "public, max-age=86400"
CONTENT_TYPES = {
    ".css": "text/css; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".svg": "image/svg+xml",
    ".woff2": "font/woff2",
    ".png": "image/png",
    ".ico": "image/x-icon",
}


def _utcnow() -> datetime:
    return datetime.now(UTC)


def sweep(app: FastAPI, now: datetime) -> int:
    """Remove ended sessions and log each token out at the controller (best effort).
    Returns how many sessions ended. Blocking; the lifespan runs it in a thread."""
    ended = app.state.store.expired(now)
    for session in ended:
        logout_quietly(app.state.http, session.token, why="idle or expired")
    if ended:
        logger.info("idle sweep ended %d session(s)", len(ended))
    for hook in app.state.sweep_hooks:
        try:
            hook(app, now)
        except Exception:
            logger.exception("sweep hook failed")
    return len(ended)


def _logout_all(app: FastAPI) -> int:
    sessions = app.state.store.drain()
    for session in sessions:
        logout_quietly(app.state.http, session.token, why="shutdown")
    return len(sessions)


async def _sweep_forever(app: FastAPI) -> None:
    while True:
        await asyncio.sleep(SWEEP_INTERVAL_S)
        try:
            await asyncio.to_thread(sweep, app, app.state.clock())
        except Exception:
            # One failed sweep (e.g. the controller is down) must not stop later ones;
            # the sessions it removed were already refused to the browser.
            logger.exception("idle sweep failed")


def _static_router(assets: AssetMap) -> APIRouter:
    router = APIRouter()

    @router.get("/static/{name:path}", include_in_schema=False)
    def static(name: str, request: Request) -> Response:
        # Only exact keys of the prebuilt asset map resolve: no filesystem path is ever
        # built from the request, so traversal is impossible by construction.
        path = assets.resolve(name)
        content_type = CONTENT_TYPES.get(path.suffix.lower()) if path is not None else None
        if path is None or content_type is None:
            return error_page(
                request, status_code=404, title="Not found", message="That file doesn't exist."
            )
        cache = IMMUTABLE if assets.is_hashed(name) else UNHASHED_CACHE
        return FileResponse(path, media_type=content_type, headers={"Cache-Control": cache})

    return router


def create_web_app(
    settings: WebSettings,
    *,
    name: str,
    routers: list[APIRouter],
    template_dirs: list[Path],
    http_factory: Callable[[WebSettings], httpx.Client] | None = None,
    clock: Callable[[], datetime] | None = None,
    csrf_failure: Callable[[Request], Response | None] | None = None,
) -> FastAPI:
    """Build a web app. `routers` hold the app's pages; `template_dirs` are searched
    before web_common's templates. `http_factory` (tests) replaces the real controller
    client; `clock` must return timezone-aware UTC. `csrf_failure`, if given, may render
    the 403 for a failed CSRF check (e.g. the sign-in form again, with a fresh token);
    returning None falls back to the standard "This form has expired" page. Either way
    the endpoint did not run."""
    assets = AssetMap.build(STATIC_DIR)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        task = asyncio.create_task(_sweep_forever(app))
        try:
            yield
        finally:
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task
            count = await asyncio.to_thread(_logout_all, app)
            if count:
                logger.info("shutdown logged out %d session(s)", count)
            app.state.http.close()

    app = FastAPI(
        title=name,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
        dependencies=[Depends(csrf_protect)],
        form_limits=FORM_LIMITS,
    )
    http = prepare_http((http_factory or default_http_factory)(settings))

    def evict(session: Session) -> None:
        logout_quietly(http, session.token, why="evicted from the session store")

    app.state.settings = settings
    app.state.clock = clock or _utcnow
    app.state.http = http
    app.state.store = SessionStore(
        idle=timedelta(minutes=settings.idle_minutes),
        max_sessions=settings.max_sessions,
        max_per_user=settings.max_sessions_per_user,
        on_evict=evict,
    )
    app.state.assets = assets
    app.state.templates = build_environment(template_dirs, assets, name)
    app.state.signin_limiter = SigninLimiter(
        per_user=settings.signin_attempts_per_minute,
        per_ip=settings.signin_failures_per_ip_per_minute,
        # monotonic in production; an injected test clock drives the window in tests
        clock=(lambda: clock().timestamp()) if clock is not None else time.monotonic,
    )
    app.state.csrf_key = secrets.token_bytes(32)
    app.state.csrf_failure = csrf_failure
    # Extra work for the idle sweep (a router's lifespan appends): hook(app, now).
    app.state.sweep_hooks = []

    install_error_handlers(app)
    app.include_router(_static_router(assets))
    for router in routers:
        app.include_router(router)
    _refuse_unprotected_routes(app)
    # add_middleware prepends: the body limit ends up inside WebMiddleware.
    app.add_middleware(RequestBodyLimitMiddleware, max_body_size=BODY_LIMIT)
    app.add_middleware(WebMiddleware)
    return app


def _refuse_unprotected_routes(app: FastAPI) -> None:
    """Every route must be an APIRoute (so the CSRF dependency runs). A raw Starlette
    Route or Mount accepting POST would bypass it. Included routers are walked through
    FastAPI's `iter_route_contexts`, which flattens nested includes."""
    for context in iter_route_contexts(app.routes):
        route = context.original_route
        if isinstance(route, APIRoute):
            continue
        methods = getattr(route, "methods", None)
        if methods is None or set(methods) - SAFE_METHODS:
            raise TypeError(f"route {getattr(route, 'path', route)!r} bypasses CSRF checks")
