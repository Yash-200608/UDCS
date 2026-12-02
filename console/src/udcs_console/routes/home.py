"""The signed-in overview: what needs attention, the fleet, recent audit events, jobs."""

from __future__ import annotations

from collections import Counter
from typing import Annotated

from fastapi import APIRouter, Depends, Request
from starlette.responses import Response

from udcs_client.api import Api
from udcs_console import admin_api
from udcs_console.routes.admin import require_admin
from udcs_console.routes.nodes import age_text, status_of
from udcs_web_common.pages import render

# Every route on this router needs a current administrator (checked at the controller
# on each request, see admin.py). FastAPI caches the dependency per request, so a route
# that also takes the `Api` from it does not ask twice.
router = APIRouter(dependencies=[Depends(require_admin)])

JOB_LIMIT = 200


def _jobs(api: Api, state: str) -> list[dict]:
    return admin_api.get(api, "/jobs", all="true", state=state, limit=JOB_LIMIT)


def _attention(node: dict, now) -> str | None:
    if node["admin_state"] == "pending":
        return "waiting for approval"
    if node["admin_state"] == "maintenance":
        return "in maintenance"
    if node["admin_state"] == "active" and node["connectivity"] == "offline":
        return f"offline, last heartbeat {age_text(node.get('last_heartbeat_at'), now)}"
    return None


@router.get("/")
def overview(request: Request, api: Annotated[Api, Depends(require_admin)]) -> Response:
    now = request.app.state.clock()
    nodes = admin_api.get(api, "/admin/nodes")
    by_lab: dict[str, Counter] = {}
    for n in nodes:
        by_lab.setdefault(n["lab"], Counter())[status_of(n)] += 1
    attention = [
        {"id": n["id"], "name": n["name"], "lab": n["lab"], "reason": reason}
        for n in nodes
        if (reason := _attention(n, now))
    ]
    counts = {}
    for state in ("running", "queued"):
        found = _jobs(api, state)
        counts[state] = f"{len(found)}+" if len(found) >= JOB_LIMIT else str(len(found))
    return render(
        request,
        "overview.html",
        {
            "nav": "overview",
            "total": len(nodes),
            "by_status": Counter(status_of(n) for n in nodes),
            "by_lab": sorted(by_lab.items()),
            "attention": attention,
            "failed": _jobs(api, "failed")[:10],
            "job_counts": counts,
            "events": admin_api.get(api, "/admin/audit-events", limit=10),
            "now": now,
        },
    )
