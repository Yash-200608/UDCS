"""Error mapping: controller errors, sign-in redirects, CSRF refusals and HTTP errors
become pages with "Reference: <request id>". Never a traceback, never raw input.

These are FastAPI exception handlers, so they run inside `security.WebMiddleware` and
every mapped error gets the security headers. Anything unhandled reaches that
middleware's last-resort 500 page instead.
"""

from __future__ import annotations

import re
from urllib.parse import quote, urlsplit

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.responses import RedirectResponse, Response

from udcs_client.output import ClientError
from udcs_web_common.csrf import CsrfRejected, expected_origin
from udcs_web_common.logging import get_logger
from udcs_web_common.pages import error_page
from udcs_web_common.polling import PollRateLimited
from udcs_web_common.sessions import SignInRequired, clear_host_cookie, forget_session
from udcs_web_common.settings import normal_origin

logger = get_logger("udcs.web.errors")

SIGNIN_PATH = "/signin"
UNREACHABLE = "Can't reach UDCS right now"
_MAX_NEXT = 2048
_JOB_PARTIAL = re.compile(r"^(/jobs/[^/]+)/partials(?:/.*)?$")


def safe_next(value: str | None) -> str:
    """A same-site relative path to return to after sign-in, or "/".

    Accepted only if it starts with a single "/", contains no backslash (browsers treat
    "/\\host" as "//host"), no control or whitespace characters, and is not too long.
    """
    if not value or len(value) > _MAX_NEXT:
        return "/"
    if not value.startswith("/") or value.startswith("//"):
        return "/"
    if "\\" in value or any(ord(c) < 0x21 or ord(c) == 0x7F for c in value):
        return "/"
    return value


def _return_path(request: Request) -> str:
    """Where a GET was going (path and query); other methods return to "/"."""
    if request.method not in ("GET", "HEAD"):
        return "/"
    path = request.url.path
    if request.url.query:
        path += "?" + request.url.query
    return safe_next(path)


def _htmx_return_path(request: Request) -> str:
    """The page an htmx poll came from, taken from HX-Current-URL (same origin only).

    A poll's own URL is a fragment; the browser's current page is where to return.
    Partial paths map to their parent page. Anything doubtful gives "/".
    """
    raw = request.headers.get("hx-current-url")
    expected = expected_origin(request)
    if not raw or not expected:
        return "/"
    try:
        parts = urlsplit(raw)
    except ValueError:
        return "/"
    if normal_origin(f"{parts.scheme}://{parts.netloc}") != expected:
        return "/"
    path = parts.path or "/"
    job = _JOB_PARTIAL.match(path)
    if job:
        path = job.group(1)
    elif path == "/partials" or path.startswith("/partials/"):
        path = "/"
    if path != "/" and parts.query:
        path += "?" + parts.query
    return safe_next(path)


def signin_redirect(request: Request) -> Response:
    target = SIGNIN_PATH
    if request.headers.get("hx-request") == "true":
        back = _htmx_return_path(request)
    else:
        back = _return_path(request)
    if back != "/":
        target += "?next=" + quote(back, safe="")
    if request.headers.get("hx-request") == "true":
        # htmx would swap a followed redirect into a fragment; ask for a full navigation.
        response: Response = Response(status_code=200, headers={"HX-Redirect": target})
    else:
        response = RedirectResponse(target, status_code=303)
    return response


def _drop_session(request: Request, response: Response) -> None:
    settings = request.app.state.settings
    request.app.state.store.drop(request.cookies.get(settings.cookie_name))
    forget_session(request)
    clear_host_cookie(response, settings.cookie_name)


def client_error_response(request: Request, exc: ClientError) -> Response:
    status = exc.status
    if status == 401:
        # The controller no longer accepts this token (expired, revoked, user
        # deactivated). The BFF session is useless: drop it and sign in again.
        response = signin_redirect(request)
        _drop_session(request, response)
        return response
    if exc.transient or status is None or 300 <= status < 400 or status >= 500:
        logger.warning("controller unavailable or failed (status %s)", status)
        return error_page(
            request,
            status_code=503,
            title=UNREACHABLE,
            message="UDCS didn't answer. Try again in a minute.",
        )
    if status == 403:
        return error_page(
            request,
            status_code=403,
            title="You don't have access to this",
            message="Your account isn't allowed to do this.",
        )
    if status == 404:
        return error_page(
            request,
            status_code=404,
            title="Not found",
            message="That page or item doesn't exist, or it's no longer there.",
        )
    if status == 429:
        return error_page(
            request,
            status_code=429,
            title="Too many requests",
            message="Wait a minute and try again.",
        )
    # 400/409/422 and anything else: show the controller's sanitized detail (H12).
    # ClientError messages are already sanitized and clipped by udcs_client.
    return error_page(
        request,
        status_code=status if 400 <= status < 500 else 502,
        title="UDCS couldn't do that",
        message="The request was refused.",
        detail=str(exc),
    )


def _client_error(request: Request, exc: Exception) -> Response:
    assert isinstance(exc, ClientError)
    return client_error_response(request, exc)


def _signin_required(request: Request, exc: Exception) -> Response:
    return signin_redirect(request)


def _csrf_rejected(request: Request, exc: Exception) -> Response:
    hook = request.app.state.csrf_failure
    response = hook(request) if hook is not None else None
    if response is not None:
        return response
    return error_page(
        request,
        status_code=403,
        title="This form has expired",
        message="Nothing was changed. Reload the page and try again.",
    )


_HTTP_TITLES = {
    400: ("Bad request", "The request couldn't be understood."),
    404: ("Not found", "That page doesn't exist."),
    405: ("Not allowed", "That action isn't available here."),
    413: ("Too large", "That upload is larger than UDCS accepts."),
}


def _http_error(request: Request, exc: Exception) -> Response:
    assert isinstance(exc, StarletteHTTPException)
    title, message = _HTTP_TITLES.get(
        exc.status_code, ("Something went wrong", "The request couldn't be completed.")
    )
    response = error_page(request, status_code=exc.status_code, title=title, message=message)
    if exc.status_code == 405 and exc.headers and "Allow" in exc.headers:
        response.headers["Allow"] = exc.headers["Allow"]
    return response


def _validation_error(request: Request, exc: Exception) -> Response:
    # Never echo the submitted values back (they may hold a password).
    return error_page(
        request,
        status_code=400,
        title="Bad request",
        message="Something in the form was missing or not valid.",
    )


def _poll_rate_limited(request: Request, exc: Exception) -> Response:
    # A fragment poll: no page, no body. htmx ignores a 429 and the next poll retries.
    return Response(status_code=429, headers={"Cache-Control": "no-store"})


def install_error_handlers(app: FastAPI) -> None:
    app.add_exception_handler(PollRateLimited, _poll_rate_limited)
    app.add_exception_handler(ClientError, _client_error)
    app.add_exception_handler(SignInRequired, _signin_required)
    app.add_exception_handler(CsrfRejected, _csrf_rejected)
    app.add_exception_handler(StarletteHTTPException, _http_error)
    app.add_exception_handler(RequestValidationError, _validation_error)
