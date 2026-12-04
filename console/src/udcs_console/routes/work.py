"""Console pages (W4): jobs, job groups, package approvals and the approvals queue.

Every list is read from the controller on each request; nothing is cached here. A
controller refusal on a POST propagates as ClientError and the console's error page
shows the controller's own detail verbatim.
"""

from __future__ import annotations

from typing import Annotated, Any
from urllib.parse import parse_qsl, urlencode, urlsplit

from fastapi import APIRouter, Depends, Form, Query, Request
from starlette.responses import RedirectResponse, Response

from udcs_client.api import Api
from udcs_client.output import ClientError
from udcs_console import admin_api
from udcs_console.routes.admin import require_admin
from udcs_web_common.pages import render

router = APIRouter(dependencies=[Depends(require_admin)])

TERMINAL = frozenset({"succeeded", "failed", "cancelled"})
JOB_STATES = ("queued", "assigned", "running", "succeeded", "failed", "cancelled")
GROUP_STATES = ("queued", "running", "succeeded", "failed", "cancelled")
PAGE = 50
Admin = Annotated[Api, Depends(require_admin)]


def _see_other(path: str) -> Response:
    return RedirectResponse(path, status_code=303)


def _owners(api: Api) -> dict[str, str]:
    return {u["id"]: u["username"] for u in admin_api.get(api, "/admin/users")}


def _nodes(api: Api) -> dict[str, dict[str, Any]]:
    return {n["id"]: n for n in admin_api.get(api, "/admin/nodes")}


def _jobs_response(
    request: Request,
    api: Api,
    *,
    view: str,
    state: str,
    before: str,
    error: str | None = None,
    status_code: int = 200,
) -> Response:
    groups_view = view == "groups"
    states = GROUP_STATES if groups_view else JOB_STATES
    if state not in states:
        state = ""
    path = "/job-groups" if groups_view else "/jobs"
    limit = 25 if groups_view else PAGE
    items, next_cursor = admin_api.get_page(
        api, path, all="true", state=state, before=before, limit=limit
    )
    # Names are looked up once per request, and only when there are rows that need them.
    owners = _owners(api) if items else {}
    nodes = _nodes(api) if not groups_view and any(i.get("node_id") for i in items) else {}
    view_name = "groups" if groups_view else "jobs"
    back = "/jobs?" + urlencode(
        {
            k: v
            for k, v in (
                ("view", view_name if groups_view else ""),
                ("state", state),
                ("before", before),
            )
            if v
        }
    )
    return render(
        request,
        "jobs.html",
        {
            "nav": "jobs",
            "view": view_name,
            "items": items,
            "next_cursor": next_cursor,
            "state": state,
            "states": states,
            "owners": owners,
            "nodes": nodes,
            "terminal": TERMINAL,
            "error": error,
            "back": back,
        },
        status_code=status_code,
    )


@router.get("/jobs")
def jobs_page(
    request: Request,
    api: Admin,
    view: Annotated[str, Query()] = "jobs",
    state: Annotated[str, Query()] = "",
    before: Annotated[str, Query()] = "",
) -> Response:
    return _jobs_response(request, api, view=view, state=state, before=before)


def _back_params(back: str) -> dict[str, str]:
    """The known params of a local /jobs path; anything else is ignored."""
    parts = urlsplit(back)
    if parts.scheme or parts.netloc or parts.path != "/jobs":
        return {}
    params = {k: v for k, v in parse_qsl(parts.query) if k in ("view", "state", "before") and v}
    if params.get("view") not in (None, "jobs", "groups"):
        del params["view"]
    return params


def _cancel(request: Request, api: Api, path: str, back: str, view: str) -> Response:
    params = {"view": view, **_back_params(back)}
    params["view"] = view  # a job cancel returns to the jobs view, a group cancel to groups
    try:
        admin_api.post(api, path)
    except ClientError as exc:
        if exc.status != 409:
            raise
        return _jobs_response(
            request,
            api,
            view=view,
            state=params.get("state", ""),
            before=params.get("before", ""),
            error=str(exc),
            status_code=409,
        )
    if view == "jobs":
        params.pop("view")
    query = urlencode(params)
    return _see_other("/jobs" + ("?" + query if query else ""))


@router.post("/jobs/{job_id}/cancel")
def cancel_job(
    request: Request, job_id: str, api: Admin, back: Annotated[str, Form()] = ""
) -> Response:
    job_id = admin_api.seg_id(job_id)
    return _cancel(request, api, f"/jobs/{job_id}/cancel", back, "jobs")


@router.post("/job-groups/{group_id}/cancel")
def cancel_group(
    request: Request, group_id: str, api: Admin, back: Annotated[str, Form()] = ""
) -> Response:
    group_id = admin_api.seg_id(group_id)
    return _cancel(request, api, f"/job-groups/{group_id}/cancel", back, "groups")


@router.get("/packages")
def packages_page(
    request: Request,
    api: Admin,
    kind: Annotated[str, Query()] = "",
    before: Annotated[str, Query()] = "",
) -> Response:
    if kind not in ("environment", "dataset"):
        kind = ""
    page = admin_api.get(
        api, "/admin/packages", state="pending", kind=kind, before=before, limit=PAGE
    )
    return render(
        request,
        "packages.html",
        {
            "nav": "packages",
            "items": page["items"],
            "next_cursor": page.get("next_cursor"),
            "kind": kind,
        },
    )


@router.get("/packages/{digest}")
def package_detail(request: Request, digest: str, api: Admin) -> Response:
    package = admin_api.get(api, f"/packages/{admin_api.seg_digest(digest)}")
    manifest = package.get("manifest") or {}
    files = manifest.get("files") or []
    return render(
        request,
        "packages_detail.html",
        {
            "nav": "packages",
            "package": package,
            "manifest": manifest,
            "files": files[:200],
            "files_hidden": max(0, len(files) - 200),
            "total_bytes": sum(f.get("size", 0) for f in files),
        },
    )


@router.post("/packages/{digest}/approve")
def approve_package(digest: str, api: Admin) -> Response:
    admin_api.post(api, f"/admin/packages/{admin_api.seg_digest(digest)}/approve")
    return _see_other("/packages")


@router.get("/approvals")
def approvals_page(request: Request, api: Admin) -> Response:
    pending_nodes = [n for n in admin_api.get(api, "/admin/nodes") if n["admin_state"] == "pending"]
    page = admin_api.get(api, "/admin/packages", state="pending", limit=PAGE)
    return render(
        request,
        "approvals.html",
        {
            "nav": "approvals",
            "nodes": pending_nodes,
            "packages": page["items"],
            "more_packages": page.get("next_cursor") is not None,
        },
    )


@router.post("/approvals/nodes/{node_id}/approve")
def approve_node(node_id: str, api: Admin) -> Response:
    admin_api.post(api, f"/admin/nodes/{admin_api.seg_id(node_id)}/approve")
    return _see_other("/approvals")


@router.post("/approvals/packages/{digest}/approve")
def approve_package_from_queue(digest: str, api: Admin) -> Response:
    admin_api.post(api, f"/admin/packages/{admin_api.seg_digest(digest)}/approve")
    return _see_other("/approvals")
