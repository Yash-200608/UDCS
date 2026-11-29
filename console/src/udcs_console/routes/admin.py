"""The console's per-request admin check.

Sign-in admits only administrators, but a role can change while a console session is
open. `require_admin` therefore asks the controller who the user is on every console
request (everything except /signin, /signout and /static), refreshes the session's
user record, and ends the session at once if the user is no longer an administrator:
the BFF session is dropped, the token is logged out at the controller and the cookie is
cleared, with the "Administrators only" page (403).

A controller 401 (token revoked, user deactivated) raises ClientError as usual, which
errors.py turns into a sign-in redirect that drops the session.
"""

from __future__ import annotations

from fastapi import FastAPI, Request
from starlette.responses import Response

from udcs_client.api import Api
from udcs_web_common.controller import api_for, logout_quietly
from udcs_web_common.logging import get_logger
from udcs_web_common.pages import render
from udcs_web_common.sessions import clear_host_cookie, current_session, forget_session

logger = get_logger("udcs.console.admin")

NOT_ADMIN = "This console is for UDCS administrators."
SIGNED_OUT = "Your account is no longer an administrator, so you have been signed out."


class NotAdmin(Exception):
    """Raised by `require_admin` after the session has been ended."""


def is_admin(user: dict) -> bool:
    return user.get("role") == "admin"


def require_admin(request: Request) -> Api:
    """FastAPI dependency: an `Api` for a signed-in administrator, checked against the
    controller now. Blocking: use it from `def` endpoints."""
    api = api_for(request)  # SignInRequired (→ redirect) without a session
    session = current_session(request)
    me = api.me()  # ClientError 401 (→ redirect, session dropped) if the token is dead
    session.user = dict(me)
    if is_admin(session.user):
        return api
    app = request.app
    app.state.store.drop(session.sid)
    forget_session(request)
    logout_quietly(app.state.http, session.token, why="no longer an administrator")
    logger.warning("console session ended: role changed", extra={"user_id": str(me.get("id"))})
    raise NotAdmin


def _not_admin(request: Request, exc: Exception) -> Response:
    response = render(
        request, "refused.html", {"message": NOT_ADMIN, "lede": SIGNED_OUT}, status_code=403
    )
    clear_host_cookie(response, request.app.state.settings.cookie_name)
    return response


def install(app: FastAPI) -> None:
    app.add_exception_handler(NotAdmin, _not_admin)
