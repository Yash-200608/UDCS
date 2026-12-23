"""The portal application: sign-in, sign-out and the signed-in home (W0)."""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime
from pathlib import Path

import httpx
from fastapi import FastAPI

from udcs_portal.routes import account, auth, catalogue, home, jobs, pool, projects, workspace
from udcs_portal.settings import PortalSettings
from udcs_web_common.app import create_web_app
from udcs_web_common.settings import WebSettings

TEMPLATES = Path(__file__).resolve().parent / "templates"


def create_portal_app(
    settings: PortalSettings,
    *,
    http_factory: Callable[[WebSettings], httpx.Client] | None = None,
    clock: Callable[[], datetime] | None = None,
) -> FastAPI:
    return create_web_app(
        settings,
        name="UDCS",
        routers=[
            auth.router,
            home.router,
            jobs.router,
            pool.router,
            catalogue.router,
            account.router,
            projects.router,
            workspace.router,
        ],
        template_dirs=[TEMPLATES],
        http_factory=http_factory,
        clock=clock,
        csrf_failure=auth.csrf_failure,
    )
