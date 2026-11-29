"""Sign-in and sign-out, shared by the portal and the console.

Both helpers are blocking (they call the controller): use them from `def` endpoints,
which FastAPI runs in a thread pool. Both are reached only through POST, so the
app-wide CSRF dependency has already checked Origin and the form token. Sign-out must
never be a GET (a cross-site image could otherwise sign users out).

The password is passed straight to `Api.login` and is never logged or stored.

Before the controller is asked, `app.state.signin_limiter` (ratelimit.py) counts the
attempt per browser TCP peer and username; over the limit, the answer is the same
"rate_limited" SigninError the controller's own 429 produces, for real and unknown
usernames alike.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Literal

from fastapi import Request
from starlette.responses import RedirectResponse, Response

from udcs_client.output import ClientError
from udcs_web_common.controller import api_for_token, logout_quietly
from udcs_web_common.errors import SIGNIN_PATH, safe_next
from udcs_web_common.logging import get_logger
from udcs_web_common.sessions import clear_host_cookie, forget_session, set_host_cookie

logger = get_logger("udcs.web.auth")

WRONG_CREDENTIALS = "Username or password is wrong."
TOO_MANY_ATTEMPTS = "Too many attempts. Wait a minute and try again."
REFUSED = "This account can't use this app."


@dataclass(frozen=True)
class SigninError:
    """A sign-in that did not produce a session; the caller re-renders its form.

    kind: "credentials" (401, also the controller's 400/422 for malformed input),
    "rate_limited" (429) or "refused" (403: `accept` rejected the user; the controller
    session has already been logged out). Controller outages are not a SigninError:
    they raise ClientError and become the "Can't reach UDCS right now" page.
    """

    kind: Literal["credentials", "rate_limited", "refused"]
    message: str
    status_code: int


def _parse_expiry(value: Any) -> datetime:
    expires_at = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    if expires_at.tzinfo is None:  # the controller sends UTC; be explicit if it is naive
        expires_at = expires_at.replace(tzinfo=UTC)
    return expires_at


def signin(
    request: Request,
    username: str,
    password: str,
    *,
    next_path: str | None = None,
    accept: Callable[[dict[str, Any]], bool] | None = None,
) -> Response | SigninError:
    """Log in at the controller and start a fresh BFF session.

    On success: a 303 to `next_path` (or the `next` query parameter) if it is a safe
    relative path, else "/". The session cookie gets a new random sid; any session the
    browser's cookie pointed to is dropped and logged out (no fixation). `accept`, if
    given, decides from the controller's user record whether this app admits the user.
    """
    app = request.app
    http = app.state.http
    settings = app.state.settings
    peer = request.client.host if request.client else "unknown"
    ticket = app.state.signin_limiter.allow(peer, username)
    if ticket is None:
        logger.warning("sign-in attempts over the BFF limit; refused before the controller")
        return SigninError("rate_limited", TOO_MANY_ATTEMPTS, 429)
    try:
        body = api_for_token(http, None).login(username, password)
    except ClientError as exc:
        if exc.status in (400, 401, 422):
            return SigninError("credentials", WRONG_CREDENTIALS, 401)
        if exc.status == 429:
            return SigninError("rate_limited", TOO_MANY_ATTEMPTS, 429)
        raise  # outage, TLS failure, 5xx: the error page with a reference
    # Right credentials: not a spraying attempt, so it stops counting against the address.
    app.state.signin_limiter.succeeded(ticket)

    token: str = body["access_token"]
    user: dict[str, Any] = dict(body["user"])
    expires_at = _parse_expiry(body["expires_at"])

    if accept is not None and not accept(user):
        logout_quietly(http, token, why="user refused by this app")
        logger.info("sign-in refused by app policy", extra={"user_id": str(user.get("id"))})
        return SigninError("refused", REFUSED, 403)

    previous = app.state.store.drop(request.cookies.get(settings.cookie_name))
    if previous is not None:
        logout_quietly(http, previous.token, why="replaced by a new sign-in")

    now = app.state.clock()
    session = app.state.store.create(token, user, expires_at, now)
    forget_session(request)

    target = safe_next(next_path if next_path is not None else request.query_params.get("next"))
    response = RedirectResponse(target, status_code=303)
    # A browser-session cookie: a persistent one would outlive a closed browser for the
    # controller session's whole lifetime (~12 h). The store enforces idle and expiry.
    set_host_cookie(response, settings.cookie_name, session.sid, max_age=None)
    clear_host_cookie(response, settings.pre_cookie_name)
    logger.info("signed in", extra={"user_id": str(user.get("id"))})
    return response


def signout(request: Request) -> Response:
    """Drop the BFF session, log the token out at the controller (best effort) and
    clear the cookie. Always ends at the sign-in page, signed in or not."""
    app = request.app
    settings = app.state.settings
    session = app.state.store.drop(request.cookies.get(settings.cookie_name))
    forget_session(request)
    if session is not None:
        logout_quietly(app.state.http, session.token, why="sign-out")
        logger.info("signed out", extra={"user_id": str(session.user.get("id"))})
    response = RedirectResponse(SIGNIN_PATH, status_code=303)
    clear_host_cookie(response, settings.cookie_name)
    return response
