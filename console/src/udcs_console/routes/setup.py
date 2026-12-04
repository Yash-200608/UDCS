"""First-run setup page (server MSI): create the first administrator.

Served only to a browser whose TCP peer is loopback (a browser on the server itself), and
only while the controller reports setup pending. Every other case is a plain 404. The
host/origin exception that lets the browser use https://localhost:<port>/setup lives in
udcs_web_common.security.setup_host_allowed and is off unless `setup_route_enabled`.
"""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Form, HTTPException, Request
from starlette.responses import RedirectResponse, Response

from udcs_client.output import ClientError
from udcs_shared.urls import is_loopback_host
from udcs_web_common.controller import api_for_token
from udcs_web_common.pages import render

router = APIRouter()

MISMATCH = "The passwords don't match."
WRONG_CODE = "That setup code is wrong."
TOO_MANY = "Too many tries. Wait a minute."
SHORT = "Use at least 12 characters."


def _open(request: Request) -> bool:
    settings = request.app.state.settings
    peer = request.client.host if request.client else None
    if not settings.setup_route_enabled or not peer or not is_loopback_host(peer):
        return False
    api = api_for_token(request.app.state.http, None)
    try:
        response = api._call("GET", "/setup/status", auth=False)
    except ClientError:
        return False
    return response.status_code == 200 and response.json().get("pending") is True


def _page(request: Request, *, error=None, errors=None, values=None, status_code=200):
    return render(
        request,
        "setup.html",
        {"error": error, "errors": errors or {}, "values": values or {}},
        status_code=status_code,
    )


@router.get("/setup")
def setup_page(request: Request) -> Response:
    if not _open(request):
        raise HTTPException(404)
    return _page(request)


@router.post("/setup")
def setup_submit(
    request: Request,
    code: Annotated[str, Form(max_length=64)],
    username: Annotated[str, Form(max_length=64)],
    display_name: Annotated[str, Form(max_length=200)],
    password: Annotated[str, Form(max_length=256)],
    password2: Annotated[str, Form(max_length=256)],
) -> Response:
    if not _open(request):
        raise HTTPException(404)
    values = {"username": username, "display_name": display_name}
    if password != password2:
        return _page(request, errors={"password2": MISMATCH}, values=values, status_code=422)
    if len(password) < 12:
        return _page(request, errors={"password": SHORT}, values=values, status_code=422)
    api = api_for_token(request.app.state.http, None)
    body = {"code": code, "username": username, "display_name": display_name, "password": password}
    response = api._call("POST", "/setup/first-admin", auth=False, json=body)
    if response.status_code == 201:
        return RedirectResponse("/signin?notice=admin-created", status_code=303)
    if response.status_code == 403:
        return _page(
            request, errors={"code": WRONG_CODE}, error=WRONG_CODE, values=values, status_code=403
        )
    if response.status_code == 429:
        return _page(request, error=TOO_MANY, values=values, status_code=429)
    if response.status_code == 409:
        return _page(
            request, errors={"username": "That username is taken."}, values=values, status_code=409
        )
    if response.status_code == 422:
        return _page(
            request, error="Check the fields and try again.", values=values, status_code=422
        )
    raise HTTPException(404)
