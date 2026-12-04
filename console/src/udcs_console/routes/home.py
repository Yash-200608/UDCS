"""The signed-in overview: what needs attention, the fleet, recent audit events, jobs."""

from __future__ import annotations

from collections import Counter
from datetime import timedelta
from typing import Annotated

from fastapi import APIRouter, Depends, Request
from starlette.responses import Response

from udcs_client.api import Api
from udcs_console import admin_api
from udcs_console.routes.admin import require_admin
from udcs_console.routes.nodes import age_text, fleet_groups, fleet_status, parse_time
from udcs_web_common.pages import render

# Every route on this router needs a current administrator (checked at the controller
# on each request, see admin.py). FastAPI caches the dependency per request, so a route
# that also takes the `Api` from it does not ask twice.
router = APIRouter(dependencies=[Depends(require_admin)])

JOB_LIMIT = 200
FAILED_WINDOW = timedelta(hours=24)
FAILED_SHOWN = 10
# Assigned = claimed by a node but not yet confirmed running there: counted as running.
RUNNING_STATES = ("running", "assigned")
FLEET_STATUSES = ("online", "offline", "maintenance", "pending", "revoked")


def _jobs(api: Api, state: str) -> list[dict]:
    return admin_api.get(api, "/jobs", all="true", state=state, limit=JOB_LIMIT)


def _attention(node: dict, now) -> tuple[str, str, str] | None:
    """(state, reason, action) for a node that needs an administrator, else None."""
    if node["admin_state"] == "pending":
        return "pending", "waiting for approval", "Review and approve"
    if node["admin_state"] == "maintenance":
        return "maintenance", "in maintenance", "Open node"
    if node["admin_state"] == "active" and node["connectivity"] == "offline":
        when = age_text(node.get("last_heartbeat_at"), now)
        return "offline", f"offline, last heartbeat {when}", "Investigate"
    return None


def _count(found: list[dict]) -> str:
    return f"{len(found)}+" if len(found) >= JOB_LIMIT else str(len(found))


def _recent_failures(jobs: list[dict], now) -> list[dict]:
    cutoff = now - FAILED_WINDOW
    recent = [
        j for j in jobs if (t := parse_time(j.get("finished_at"))) is not None and t >= cutoff
    ]
    return recent[:FAILED_SHOWN]


def _context(request: Request, api: Api) -> dict:
    now = request.app.state.clock()
    nodes = admin_api.get(api, "/admin/nodes")
    lab_of = {n["id"]: n["lab"] for n in nodes}
    by_lab: dict[str, Counter] = {}
    for n in nodes:
        by_lab.setdefault(n["lab"], Counter())[fleet_status(n)] += 1
    attention = [
        {
            "id": n["id"],
            "name": n["name"],
            "lab": n["lab"],
            "state": found[0],
            "reason": found[1],
            "action": found[2],
        }
        for n in nodes
        if (found := _attention(n, now))
    ]
    running = [j for state in RUNNING_STATES for j in _jobs(api, state)]
    queued = _jobs(api, "queued")
    # Only a job a node holds has a lab; a queued job has none yet.
    running_by_lab = Counter(lab_of[j["node_id"]] for j in running if j.get("node_id") in lab_of)
    return {
        "total": len(nodes),
        "by_status": Counter(fleet_status(n) for n in nodes),
        "by_lab": sorted(by_lab.items()),
        "fleet": fleet_groups(nodes, now),
        "running_by_lab": running_by_lab,
        "attention": attention,
        "failed": _recent_failures(_jobs(api, "failed"), now),
        "job_counts": {"running": _count(running), "queued": _count(queued)},
        "events": admin_api.get(api, "/admin/audit-events", limit=10),
        "now": now,
        "statuses": FLEET_STATUSES,
    }


@router.get("/")
def overview(request: Request, api: Annotated[Api, Depends(require_admin)]) -> Response:
    return render(request, "overview.html", {"nav": "overview", **_context(request, api)})


@router.get("/overview/live")
def overview_live(request: Request, api: Annotated[Api, Depends(require_admin)]) -> Response:
    """The page body without the shell: polled every 15 s by the overview (htmx)."""
    return render(request, "overview_live.html", _context(request, api))
