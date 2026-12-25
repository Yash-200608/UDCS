"""Application factory."""

from __future__ import annotations

from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from datetime import datetime
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from udcs_controller import __version__
from udcs_controller.audit.router import router as audit_router
from udcs_controller.auth.router import router as auth_router
from udcs_controller.config import Settings, log_trusted_proxies
from udcs_controller.core.body_limits import BodyLimitMiddleware, largest_body
from udcs_controller.core.ratelimit import RateLimiter
from udcs_controller.core.request_context import request_context_middleware
from udcs_controller.credential_check import check_credential
from udcs_controller.database.base import utcnow
from udcs_controller.database.session import create_db_engine, make_sessionmaker
from udcs_controller.jobs.agent_router import router as job_agent_router
from udcs_controller.jobs.groups_router import router as job_groups_router
from udcs_controller.jobs.router import router as jobs_router
from udcs_controller.nodes.agent_router import router as agent_router
from udcs_controller.nodes.router import router as nodes_router
from udcs_controller.nodes.service import UtilizationCache
from udcs_controller.packages.router import agent_router as package_agent_router
from udcs_controller.packages.router import router as packages_router
from udcs_controller.packages.service import BlobStore
from udcs_controller.setup.router import router as setup_router

API_PREFIX = "/api/v1"
_ERRORS_LISTED = 20


async def _invalid_request(_request: Request, exc: RequestValidationError) -> JSONResponse:
    """FastAPI's 422 echoes each error's input, which for a missing member is the whole
    object around it: a body could be encoded many times over, on the event loop."""
    errors = [
        {key: error[key] for key in ("type", "loc", "msg")}
        for error in exc.errors()[:_ERRORS_LISTED]
    ]
    return JSONResponse({"detail": errors}, status_code=422)


def create_app(
    settings: Settings | None = None, *, clock: Callable[[], datetime] | None = None
) -> FastAPI:
    settings = settings or Settings()  # type: ignore[call-arg]  # values come from env
    log_trusted_proxies(settings.trusted_proxies)
    if settings.body_buffer_bytes < largest_body(settings.package_policy):
        raise ValueError(
            "UDCS_BODY_BUFFER_BYTES must be at least the largest request body "
            f"({largest_body(settings.package_policy)} bytes with this package policy)"
        )
    engine = create_db_engine(settings.database_url)

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        yield
        engine.dispose()

    app = FastAPI(title="UDCS Controller", version=__version__, lifespan=lifespan)
    app.add_exception_handler(RequestValidationError, _invalid_request)
    app.state.settings = settings
    app.state.engine = engine
    app.state.sessionmaker = make_sessionmaker(engine)
    app.state.clock = clock or utcnow
    # Leases are not reaped during the first lease period after start (controller restart).
    app.state.started_at = app.state.clock()
    app.state.blob_store = BlobStore(Path(settings.blob_dir))
    app.state.login_limiter = RateLimiter(settings.login_attempts_per_minute, 60)
    app.state.login_ip_limiter = RateLimiter(settings.login_attempts_per_ip_per_minute, 60)
    # One 'rate limited' audit row per address per window, so a flood cannot grow the table.
    app.state.login_refusal_audit_limiter = RateLimiter(1, 60)
    app.state.enroll_limiter = RateLimiter(settings.enroll_attempts_per_minute, 60)
    app.state.utilization_cache = UtilizationCache()  # G1 block of /resources/summary

    # The last one added is outermost. The body limit has to be the inner one: an http
    # middleware between it and FastAPI wraps its refusals in an ExceptionGroup, which
    # FastAPI answers with 400.
    app.add_middleware(BodyLimitMiddleware, check_credential=check_credential)
    app.middleware("http")(request_context_middleware)

    for router in (
        auth_router,
        nodes_router,
        agent_router,
        audit_router,
        jobs_router,
        job_groups_router,
        job_agent_router,
        packages_router,
        package_agent_router,
        setup_router,
    ):
        app.include_router(router, prefix=API_PREFIX)

    @app.get("/healthz", tags=["health"])
    def healthz() -> dict[str, str]:
        return {"status": "ok", "version": __version__}

    @app.get("/readyz", tags=["health"])
    def readyz() -> JSONResponse:
        try:
            with engine.connect() as connection:
                connection.execute(text("SELECT 1"))
        except SQLAlchemyError:
            return JSONResponse({"status": "database unavailable"}, status_code=503)
        return JSONResponse({"status": "ready"})

    return app
