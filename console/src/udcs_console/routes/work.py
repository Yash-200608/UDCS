"""Console pages (W4): jobs, job groups, package approvals and the approvals queue.

Every list is read from the controller on each request; nothing is cached here. A
controller refusal on a POST propagates as ClientError and the console's error page
shows the controller's own detail verbatim.
"""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query, Request
from starlette.responses import RedirectResponse, Response

from udcs_client.api import Api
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


@router.get("/jobs")
def jobs_page(
    request: Request,
    api: Admin,
    view: Annotated[str, Query()] = "jobs",
    state: Annotated[str, Query()] = "",
    before: Annotated[str, Query()] = "",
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
    return render(
        request,
        "jobs.html",
        {
            "nav": "jobs",
            "view": "groups" if groups_view else "jobs",
            "items": items,
            "next_cursor": next_cursor,
            "state": state,
            "states": states,
            "owners": _owners(api),
            "nodes": _nodes(api),
            "terminal": TERMINAL,
        },
    )


@router.post("/jobs/{job_id}/cancel")
def cancel_job(job_id: str, api: Admin) -> Response:
    admin_api.post(api, f"/jobs/{job_id}/cancel")
    return _see_other("/jobs")


@router.post("/job-groups/{group_id}/cancel")
def cancel_group(group_id: str, api: Admin) -> Response:
    admin_api.post(api, f"/job-groups/{group_id}/cancel")
    return _see_other("/jobs?view=groups")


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
    package = admin_api.get(api, f"/packages/{digest}")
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
    admin_api.post(api, f"/admin/packages/{digest}/approve")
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
    admin_api.post(api, f"/admin/nodes/{node_id}/approve")
    return _see_other("/approvals")


@router.post("/approvals/packages/{digest}/approve")
def approve_package_from_queue(digest: str, api: Admin) -> Response:
    admin_api.post(api, f"/admin/packages/{digest}/approve")
    return _see_other("/approvals")
