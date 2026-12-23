"""The console application: admin-only sign-in, sign-out and the overview shell (W0)."""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime
from pathlib import Path

import httpx
from fastapi import FastAPI

from udcs_console import filters
from udcs_console.routes import access, admin, auth, home, nodes, setup, work
from udcs_console.settings import ConsoleSettings
from udcs_web_common.app import create_web_app
from udcs_web_common.settings import WebSettings

TEMPLATES = Path(__file__).resolve().parent / "templates"


def create_console_app(
    settings: ConsoleSettings,
    *,
    http_factory: Callable[[WebSettings], httpx.Client] | None = None,
    clock: Callable[[], datetime] | None = None,
) -> FastAPI:
    app = create_web_app(
        settings,
        name="UDCS Console",
        routers=[auth.router, setup.router, home.router, nodes.router, access.router, work.router],
        template_dirs=[TEMPLATES],
        http_factory=http_factory,
        clock=clock,
        csrf_failure=auth.csrf_failure,
    )
    admin.install(app)
    filters.install(app.state.templates)
    return app
