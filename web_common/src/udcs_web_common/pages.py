"""Rendering HTML pages: the one place templates get their common context.

Every page gets `csrf` (the session's token, or a fresh sign-in token whose nonce
cookie is set on the same response), `user` (the controller's user record, never the
token), `request_id` (shown as "Reference: …" on error pages), `asset_url` and
`app_name`. Autoescaping is always on. The `Request` itself is deliberately not in the
context (it would expose headers, cookies and app state to every template); a page that
needs a request value (a path, a query parameter) gets it passed explicitly.
"""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Any

import jinja2
from fastapi import Request
from starlette.responses import HTMLResponse

from udcs_shared.logs import request_id_var
from udcs_web_common.assets import AssetMap
from udcs_web_common.csrf import pre_token_for, set_pre_cookie
from udcs_web_common.sessions import get_session

TEMPLATES = Path(__file__).resolve().parent / "templates"


def build_environment(
    template_dirs: list[Path], assets: AssetMap, app_name: str
) -> jinja2.Environment:
    """App templates first, then web_common's (so an app can override error.html)."""
    env = jinja2.Environment(
        loader=jinja2.FileSystemLoader([*map(str, template_dirs), str(TEMPLATES)]),
        autoescape=True,
        trim_blocks=True,
        lstrip_blocks=True,
    )
    env.globals["asset_url"] = assets.url
    env.globals["app_name"] = app_name
    return env


def render(
    request: Request,
    name: str,
    context: Mapping[str, Any] | None = None,
    *,
    status_code: int = 200,
    headers: Mapping[str, str] | None = None,
    forms: bool = True,
) -> HTMLResponse:
    """Render `name`. `forms=False` skips the session and CSRF lookup (the last-resort
    500 page, which must not depend on the code that may have just failed)."""
    session = get_session(request) if forms else None
    nonce: str | None = None
    if not forms:
        csrf = ""
    elif session is not None:
        csrf = session.csrf
    else:
        csrf, nonce = pre_token_for(request)
    values: dict[str, Any] = {
        "csrf": csrf,
        "user": session.user if session is not None else None,
        "request_id": request_id_var.get() or "",
    }
    values.update(context or {})
    body = request.app.state.templates.get_template(name).render(values)
    response = HTMLResponse(body, status_code=status_code, headers=dict(headers or {}))
    if nonce is not None:
        set_pre_cookie(request, response, nonce)
    return response


def error_page(
    request: Request,
    *,
    status_code: int,
    title: str,
    message: str,
    detail: str | None = None,
    forms: bool = True,
) -> HTMLResponse:
    """The standard error page: a title, one sentence, optional sanitized detail and
    "Reference: <request id>". Never a traceback."""
    return render(
        request,
        "error.html",
        {"title": title, "message": message, "detail": detail, "status_code": status_code},
        status_code=status_code,
        forms=forms,
    )
