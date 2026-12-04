"""Console sign-in and sign-out. Only administrators get a session."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Form, Request
from starlette.responses import RedirectResponse, Response

from udcs_console.routes.admin import NOT_ADMIN, is_admin
from udcs_web_common.auth import SigninError, signin, signout
from udcs_web_common.errors import safe_next
from udcs_web_common.pages import render
from udcs_web_common.sessions import get_session

router = APIRouter()

FORM_EXPIRED = "Your sign-in form expired. Try again."
# Fixed texts for ?notice= (never echo the query value itself).
NOTICES = {"admin-created": "Administrator created. Sign in."}


def _next(value: str | None) -> str | None:
    """A safe relative `next` to carry through the form, or None for the default."""
    target = safe_next(value)
    return None if target == "/" else target


def _signin_page(
    request: Request,
    *,
    error: str | None = None,
    username: str = "",
    next_path: str | None = None,
    notice: str | None = None,
    status_code: int = 200,
) -> Response:
    return render(
        request,
        "signin.html",
        {"error": error, "notice": notice, "username": username, "next": _next(next_path)},
        status_code=status_code,
    )


@router.get("/signin")
def signin_page(request: Request) -> Response:
    if get_session(request) is not None:
        return RedirectResponse("/", status_code=303)
    return _signin_page(
        request,
        next_path=request.query_params.get("next"),
        notice=NOTICES.get(request.query_params.get("notice", "")),
    )


@router.post("/signin")
def signin_submit(
    request: Request,
    username: Annotated[str, Form()],
    password: Annotated[str, Form()],
    next: Annotated[str | None, Form()] = None,
) -> Response:
    result = signin(request, username, password, next_path=next or None, accept=is_admin)
    if isinstance(result, SigninError):
        if result.kind == "refused":  # the controller session is already logged out
            return render(request, "refused.html", {"message": NOT_ADMIN}, status_code=403)
        return _signin_page(
            request,
            error=result.message,
            username=username,
            next_path=next,
            status_code=result.status_code,
        )
    return result


@router.post("/signout")
def signout_submit(request: Request) -> Response:
    return signout(request)


def csrf_failure(request: Request) -> Response | None:
    """A failed sign-in CSRF check re-renders the form with a fresh token."""
    if request.url.path != "/signin":
        return None
    return _signin_page(request, error=FORM_EXPIRED, status_code=403)
