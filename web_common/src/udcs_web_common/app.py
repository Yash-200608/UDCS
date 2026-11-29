"""`create_web_app`: the FastAPI factory both web apps build on.

Layers, outermost first:

1. `security.WebMiddleware`: request id, host check, security headers on every
   response, access log, last-resort 500 page.
2. Starlette's exception middleware with the handlers from errors.py (controller errors,
   sign-in redirects, CSRF refusals, 404/405/400): inside (1), so they get the headers.
3. The app-wide `csrf_protect` dependency, which runs before every endpoint. The
   session is loaded lazily (`sessions.get_session`, cached per request) by whichever
   of CSRF, `current_session`, `api_for` or `render` needs it first.

`app.state`: settings, store, http (shared controller client), templates (a
`jinja2.Environment`), assets, clock, csrf_key (per-process HMAC key for sign-in form
tokens) and csrf_failure (optional page hook).
"""

from __future__ import annotations

import asyncio
import contextlib
import secrets
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
from fastapi import APIRouter, Depends, FastAPI, Request
from fastapi.routing import APIRoute, iter_route_contexts
from starlette.responses import FileResponse, Response

from udcs_web_common.assets import AssetMap
from udcs_web_common.controller import default_http_factory, logout_quietly, prepare_http
from udcs_web_common.csrf import SAFE_METHODS, csrf_protect
from udcs_web_common.errors import install_error_handlers
from udcs_web_common.logging import get_logger
from udcs_web_common.pages import build_environment, error_page
from udcs_web_common.security import IMMUTABLE, WebMiddleware
from udcs_web_common.sessions import Session, SessionStore
from udcs_web_common.settings import WebSettings

logger = get_logger("udcs.web.app")

STATIC_DIR = Path(__file__).resolve().parent / "static"
SWEEP_INTERVAL_S = 60.0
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
    )
    http = prepare_http((http_factory or default_http_factory)(settings))

    def evict(session: Session) -> None:
        logout_quietly(http, session.token, why="evicted: session store full")

    app.state.settings = settings
    app.state.clock = clock or _utcnow
    app.state.http = http
    app.state.store = SessionStore(
        idle=timedelta(minutes=settings.idle_minutes),
        max_sessions=settings.max_sessions,
        on_evict=evict,
    )
    app.state.assets = assets
    app.state.templates = build_environment(template_dirs, assets, name)
    app.state.csrf_key = secrets.token_bytes(32)
    app.state.csrf_failure = csrf_failure

    install_error_handlers(app)
    app.include_router(_static_router(assets))
    for router in routers:
        app.include_router(router)
    _refuse_unprotected_routes(app)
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
