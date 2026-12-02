"""Console pages (W4): enrollment keys, users and the audit log.

Every route is admin-only (router-level `require_admin`, checked at the controller on
each request). Controller refusals (4xx other than 401) are shown verbatim on the page
that asked; 401 and 5xx keep the app-wide handling in web_common.errors.

An enrollment key's secret is returned by the controller exactly once. It is rendered
directly from the POST response with `Cache-Control: no-store`: it is never put in the
session, a redirect, a URL or a log line, so a GET of /keys cannot show it again.
"""

from __future__ import annotations

from typing import Annotated, Any
from urllib.parse import quote

from fastapi import APIRouter, Depends, Form, Request
from starlette.responses import RedirectResponse, Response

from udcs_client.api import Api
from udcs_client.output import ClientError
from udcs_console import admin_api
from udcs_console.routes.admin import require_admin
from udcs_web_common.pages import render

router = APIRouter(dependencies=[Depends(require_admin)])

ROLES = ("student", "researcher", "admin")
NOTICES = {
    "created": "User created.",
    "role": "Role changed.",
    "name": "Display name changed.",
    "deactivated": "User deactivated; their sessions are revoked.",
    "activated": "User reactivated.",
    "revoked": "Enrollment key revoked.",
}
NO_STORE = {"Cache-Control": "no-store"}
Admin = Annotated[Api, Depends(require_admin)]


def refusal(exc: ClientError) -> str | None:
    """The controller's own message for a 4xx refusal, else None (the caller re-raises)."""
    if exc.status is not None and 400 <= exc.status < 500 and exc.status != 401:
        return str(exc)
    return None


def _status_for(exc: ClientError) -> int:
    return exc.status if exc.status in (403, 404, 409, 422) else 400


def _to_int(raw: str, label: str, errors: dict[str, str]) -> int | None:
    try:
        return int(raw.strip())
    except ValueError:
        errors[label] = "Enter a whole number."
        return None


# -- enrollment keys -------------------------------------------------------------------------


def _keys_page(
    request: Request,
    api: Api,
    *,
    error: str | None = None,
    errors: dict[str, str] | None = None,
    form: dict[str, Any] | None = None,
    notice: str | None = None,
    status_code: int = 200,
) -> Response:
    keys = admin_api.get(api, "/admin/enrollment-keys")
    return render(
        request,
        "keys.html",
        {
            "nav": "keys",
            "keys": keys,
            "error": error,
            "errors": errors or {},
            "form": form or {},
            "notice": notice,
        },
        status_code=status_code,
        headers=NO_STORE,
    )


@router.get("/keys")
def keys_list(request: Request, api: Admin, done: str | None = None) -> Response:
    return _keys_page(request, api, notice=NOTICES["revoked"] if done == "revoked" else None)


@router.post("/keys")
def keys_create(
    request: Request,
    api: Admin,
    lab: Annotated[str, Form()] = "",
    max_uses: Annotated[str, Form()] = "50",
    ttl_minutes: Annotated[str, Form()] = "1440",
    auto_approve: Annotated[str, Form()] = "",
    note: Annotated[str, Form()] = "",
) -> Response:
    form = {
        "lab": lab,
        "max_uses": max_uses,
        "ttl_minutes": ttl_minutes,
        "auto_approve": bool(auto_approve),
        "note": note,
    }
    errors: dict[str, str] = {}
    uses = _to_int(max_uses, "max_uses", errors)
    ttl = _to_int(ttl_minutes, "ttl_minutes", errors)
    if errors:
        return _keys_page(request, api, errors=errors, form=form, status_code=422)
    try:
        created = admin_api.post(
            api,
            "/admin/enrollment-keys",
            {
                "lab": lab.strip(),
                "max_uses": uses,
                "ttl_minutes": ttl,
                "auto_approve": bool(auto_approve),
                "note": note,
            },
        )
    except ClientError as exc:
        message = refusal(exc)
        if message is None:
            raise
        return _keys_page(request, api, error=message, form=form, status_code=_status_for(exc))
    secret = created.pop("key")
    return render(
        request,
        "keys_created.html",
        {"nav": "keys", "key": created, "secret": secret},
        headers=NO_STORE,
    )


@router.post("/keys/{key_id}/revoke")
def keys_revoke(request: Request, api: Admin, key_id: str) -> Response:
    try:
        admin_api.post(api, f"/admin/enrollment-keys/{quote(key_id, safe='')}/revoke")
    except ClientError as exc:
        message = refusal(exc)
        if message is None:
            raise
        return _keys_page(request, api, error=message, status_code=_status_for(exc))
    return RedirectResponse("/keys?done=revoked", status_code=303)


# -- users -----------------------------------------------------------------------------------


def _users_page(
    request: Request,
    api: Api,
    *,
    error: str | None = None,
    form: dict[str, Any] | None = None,
    notice: str | None = None,
    status_code: int = 200,
) -> Response:
    users = admin_api.get(api, "/admin/users")
    return render(
        request,
        "users.html",
        {
            "nav": "users",
            "users": users,
            "roles": ROLES,
            "error": error,
            "form": form or {},
            "notice": notice,
        },
        status_code=status_code,
        headers=NO_STORE,
    )


@router.get("/users")
def users_list(request: Request, api: Admin, done: str | None = None) -> Response:
    notice = NOTICES.get(done or "") if done != "revoked" else None
    return _users_page(request, api, notice=notice)


def _user_action(
    request: Request, api: Api, user_id: str, body: dict[str, Any], done: str
) -> Response:
    try:
        admin_api.patch(api, f"/admin/users/{quote(user_id, safe='')}", body)
    except ClientError as exc:
        message = refusal(exc)
        if message is None:
            raise
        return _users_page(request, api, error=message, status_code=_status_for(exc))
    return RedirectResponse(f"/users?done={done}", status_code=303)


@router.post("/users")
def users_create(
    request: Request,
    api: Admin,
    username: Annotated[str, Form()] = "",
    display_name: Annotated[str, Form()] = "",
    role: Annotated[str, Form()] = "student",
    password: Annotated[str, Form()] = "",
) -> Response:
    # The password is typed by the administrator and never echoed back: it is not in
    # `form`, so no template can write it out.
    form = {"username": username, "display_name": display_name, "role": role}
    try:
        admin_api.post(
            api,
            "/admin/users",
            {
                "username": username.strip(),
                "display_name": display_name.strip(),
                "role": role,
                "password": password,
            },
        )
    except ClientError as exc:
        message = refusal(exc)
        if message is None:
            raise
        return _users_page(request, api, error=message, form=form, status_code=_status_for(exc))
    return RedirectResponse("/users?done=created", status_code=303)


@router.post("/users/{user_id}/role")
def users_role(
    request: Request, api: Admin, user_id: str, role: Annotated[str, Form()] = ""
) -> Response:
    return _user_action(request, api, user_id, {"role": role}, "role")


@router.post("/users/{user_id}/name")
def users_name(
    request: Request, api: Admin, user_id: str, display_name: Annotated[str, Form()] = ""
) -> Response:
    return _user_action(request, api, user_id, {"display_name": display_name.strip()}, "name")


@router.post("/users/{user_id}/activate")
def users_activate(request: Request, api: Admin, user_id: str) -> Response:
    return _user_action(request, api, user_id, {"is_active": True}, "activated")


@router.post("/users/{user_id}/deactivate")
def users_deactivate(
    request: Request, api: Admin, user_id: str, confirm: Annotated[str, Form()] = ""
) -> Response:
    users = admin_api.get(api, "/admin/users")
    target = next((u for u in users if u["id"] == user_id), None)
    if target is None:
        return _users_page(request, api, error="user not found", status_code=404)
    if confirm != target["username"]:
        return _users_page(
            request,
            api,
            error=f"Not deactivated: type the username ({target['username']}) exactly to confirm.",
            status_code=422,
        )
    return _user_action(request, api, user_id, {"is_active": False}, "deactivated")


# -- audit -----------------------------------------------------------------------------------


@router.get("/audit")
def audit(request: Request, api: Admin, action: str = "", before: str = "") -> Response:
    action = action.strip()
    context: dict[str, Any] = {
        "nav": "audit",
        "events": [],
        "names": {},
        "action": action,
        "error": None,
        "older": None,
        "paged": bool(before),
    }
    try:
        events, next_cursor = admin_api.get_page(
            api, "/admin/audit-events", action=action, before=before, limit=50
        )
    except ClientError as exc:
        message = refusal(exc)
        if message is None:
            raise
        context["error"] = message
        return render(request, "audit.html", context, status_code=_status_for(exc))
    context["events"] = events
    context["names"] = {u["id"]: u["username"] for u in admin_api.get(api, "/admin/users")}
    if next_cursor:
        older = "/audit?before=" + quote(next_cursor, safe="")
        if action:
            older += "&action=" + quote(action, safe="")
        context["older"] = older
    return render(request, "audit.html", context)
