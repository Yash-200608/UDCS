"""Console nodes pages (W4): the fleet table, one node's page and its admin actions.

Every action is a POST form (CSRF field, checked by the web layer) that calls one
controller endpoint and answers 303 back to the node page with a fixed notice key, or
re-renders the page with the controller's own refusal text. Nothing here decides
whether an action is allowed: the controller does, and its reason is shown verbatim.
"""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Form, Request
from fastapi.routing import APIRoute
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.responses import RedirectResponse, Response

from udcs_client.api import Api
from udcs_client.output import ClientError
from udcs_console import admin_api
from udcs_console.routes.admin import require_admin
from udcs_console.viewmodels import split_bar, tile_for, tile_size
from udcs_web_common.pages import error_page, render

router = APIRouter(dependencies=[Depends(require_admin)])

Admin = Annotated[Api, Depends(require_admin)]


def _node_id(node_id: str) -> str:
    """The node id from the URL, as canonical UUID text or a 404 page before any controller
    call: `abc?x=1` must never reach a controller path."""
    return admin_api.seg_id(node_id)


NodeId = Annotated[str, Depends(_node_id)]

# The web layer caps a form field at 16 KiB (web_common.csrf.FORM_LIMITS), counted on the
# urlencoded body (a browser encodes quotes, braces and spaces as 3 bytes). A report is
# about 400 bytes plus 140 per finding (measured with ExposureReport.model_dump_json: 11
# findings 2 KiB, 1015 findings 144 KiB), about 1.55x that once encoded, so roughly 60
# findings fit and a longer one must go through the CLI.
PASTE_LIMIT = 16 * 1024
REPORT_TOO_LARGE = (
    f"This report is over {PASTE_LIMIT // 1024} KiB, more than the form accepts. "
    "Nothing was recorded. Upload it from the command line instead: "
    "udcs admin audit-upload NODE_ID report.json"
)


class _OversizeAware(APIRoute):
    """Turns the shared form parser's 400 for an over-long field into a clear page. The
    parser runs inside the route (an app-wide dependency), so only a route class sees it."""

    def get_route_handler(self):
        handler = super().get_route_handler()

        async def wrapped(request: Request) -> Response:
            try:
                return await handler(request)
            except StarletteHTTPException as exc:
                length = request.headers.get("content-length", "")
                if exc.status_code == 400 and length.isdigit() and int(length) > PASTE_LIMIT:
                    return error_page(
                        request, status_code=413, title="Report too large", message=REPORT_TOO_LARGE
                    )
                raise

        return wrapped


NOTICES = {
    "approved": "Node approved.",
    "active": "Node set to active.",
    "maintenance": "Node set to maintenance.",
    "revoked": "Node revoked. Its credential no longer works.",
    "granted": "User-code eligibility granted.",
    "withdrawn": "User-code eligibility withdrawn.",
    "audit": "Exposure audit recorded. The controller judged it again; see the verdict below.",
}
# Controller refusals worth showing on the page; anything else (401, 5xx) is the shared
# error handler's job.
SHOWN_STATUSES = {400, 404, 409, 422}


def parse_time(value: str | None) -> datetime | None:
    if not value:
        return None
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def age_text(value: str | None, now: datetime) -> str:
    """'42 s ago', '5 min ago', ... or 'never' when the controller has no timestamp."""
    then = parse_time(value)
    if then is None:
        return "never"
    seconds = max(0, int((now - then).total_seconds()))
    if seconds < 90:
        return f"{seconds} s ago"
    if seconds < 90 * 60:
        return f"{round(seconds / 60)} min ago"
    if seconds < 48 * 3600:
        return f"{round(seconds / 3600)} h ago"
    return f"{seconds // 86400} d ago"


def status_of(node: dict) -> str:
    """online/offline only mean something for an approved node."""
    if node["admin_state"] in ("pending", "revoked"):
        return node["admin_state"]
    return node["connectivity"]


def gpu_names(node: dict) -> str:
    gpus = (node.get("inventory") or {}).get("gpus") or []
    return ", ".join(g["name"] for g in gpus) or "none reported"


def eligibility(node: dict) -> str:
    if node.get("user_code_allowed"):
        return "blocked now" if node.get("user_code_blocked") else "eligible"
    return "not eligible"


def gib(value: int | None) -> str:
    return f"{value / 2**30:.1f} GiB" if value is not None else "unknown"


def heartbeat_seconds(node: dict, now: datetime) -> float | None:
    beat = parse_time(node.get("last_heartbeat_at"))
    return None if beat is None else max(0.0, (now - beat).total_seconds())


def fleet_status(node: dict) -> str:
    """Like status_of, but a node in maintenance is its own group: it is neither online nor
    offline for scheduling, whatever its connectivity."""
    return "maintenance" if node["admin_state"] == "maintenance" else status_of(node)


def fleet_groups(nodes: list[dict], now: datetime) -> list[dict]:
    """The fleet map's data: [{lab, tiles: [{id, name, css, label}]}], labs and nodes sorted
    by name. Tile colour and size are chosen here as class names (the CSP forbids style=).
    Revoked nodes are left off the map: they are counted in the pills and listed in the table,
    but as tiles they would crowd out the machines that can still do work."""
    groups: dict[str, list[dict]] = {}
    live = (n for n in nodes if n["admin_state"] != "revoked")
    for n in sorted(live, key=lambda n: (n["lab"], n["name"])):
        inventory = n.get("inventory") or {}
        protection = (n.get("latest_telemetry") or {}).get("protection") or {}
        tile = tile_for(
            fleet_status(n),
            level=protection.get("level"),
            heartbeat_age_seconds=heartbeat_seconds(n, now),
            size=tile_size(
                len(inventory.get("gpus") or []), (inventory.get("cpu") or {}).get("logical_cores")
            ),
        )
        groups.setdefault(n["lab"], []).append(
            {"id": n["id"], "name": n["name"], "css": tile.css, "label": tile.label}
        )
    return [{"lab": lab, "tiles": tiles} for lab, tiles in groups.items()]


def usage_rows(usage: dict | None, memory_total_bytes: int | None) -> list[dict]:
    """One row per resource for the node page's usage split bars. A resource the node did
    not report gets a bar that says so. Memory is measured against installed memory; GPU
    memory has no installed total in the report (adapters are not matched to inventory), so
    it is text only."""
    if not usage:
        return []
    cpu, memory = usage.get("cpu_percent"), usage.get("memory_bytes")
    in_use = (memory or {}).get("total")
    capacity = max(memory_total_bytes or 0, in_use or 0) or None
    rows = [
        {
            "name": "CPU",
            "bar": split_bar((cpu or {}).get("udcs"), (cpu or {}).get("total"), 100),
            "text": (
                f"{cpu['udcs']:.1f}% UDCS of {cpu['total']:.1f}% total" if cpu else "Not reported"
            ),
        },
        {
            "name": "Memory",
            "bar": split_bar((memory or {}).get("udcs"), in_use, capacity),
            "text": (
                f"{gib(int(memory['udcs']))} UDCS of {gib(int(memory['total']))} in use"
                if memory
                else "Not reported"
            ),
        },
    ]
    for g in usage.get("gpus") or []:
        util, vram = g["utilization_percent"], g["dedicated_memory_bytes"]
        rows.append(
            {
                "name": f"GPU {g['adapter']}",
                "bar": split_bar(util.get("udcs"), util.get("total"), 100),
                "text": (
                    f"{util['udcs']:.1f}% UDCS of {util['total']:.1f}% total, memory "
                    f"{gib(int(vram['udcs']))} UDCS of {gib(int(vram['total']))}"
                ),
            }
        )
    return rows


def _row(node: dict, now: datetime) -> dict:
    return {
        **node,
        "status": status_of(node),
        "gpus_text": gpu_names(node),
        "heartbeat": age_text(node.get("last_heartbeat_at"), now),
        "heartbeat_seconds": heartbeat_seconds(node, now),
        "eligibility": eligibility(node),
    }


@router.get("/nodes")
def node_list(
    request: Request, api: Admin, lab: str = "", state: str = "", status: str = ""
) -> Response:
    now = request.app.state.clock()
    nodes = admin_api.get(api, "/admin/nodes")
    shown = [
        n
        for n in nodes
        if (not lab or n["lab"] == lab)
        and (not state or n["admin_state"] == state)
        and (not status or status_of(n) == status)
    ]
    return render(
        request,
        "nodes.html",
        {
            "nav": "nodes",
            "rows": [_row(n, now) for n in shown],
            "fleet": fleet_groups(shown, now),
            "total": len(nodes),
            "labs": sorted({n["lab"] for n in nodes}),
            "states": ["pending", "active", "maintenance", "revoked"],
            "lab": lab,
            "state": state,
            "statuses": ["online", "offline"],
            "status": status,
        },
    )


def _detail(
    request: Request,
    api: Api,
    node_id: str,
    *,
    error: str | None = None,
    notice: str | None = None,
    status_code: int = 200,
    form: dict[str, str] | None = None,
) -> Response:
    now = request.app.state.clock()
    try:
        node = admin_api.get(api, f"/admin/nodes/{node_id}")
    except ClientError as exc:
        if exc.status in (404, 422):
            return error_page(
                request,
                status_code=404,
                title="Node not found",
                message="The controller has no node with this id.",
            )
        raise
    audits = admin_api.get(api, f"/admin/nodes/{node_id}/exposure-audits")
    telemetry = node.get("latest_telemetry") or {}
    inventory = node.get("inventory")
    return render(
        request,
        "nodes_detail.html",
        {
            "nav": "nodes",
            "node": _row(node, now),
            "inventory": inventory,
            "telemetry": telemetry,
            "protection": telemetry.get("protection"),
            "usage": telemetry.get("usage"),
            "usage_rows": usage_rows(telemetry.get("usage"), telemetry.get("memory_total_bytes")),
            "disk_busy": (telemetry.get("usage") or {}).get("disk_busy_percent"),
            "audits": audits,
            "now": now,
            "error": error,
            "notice": notice,
            "form": form or {},
        },
        status_code=status_code,
    )


@router.get("/nodes/{node_id}")
def node_page(request: Request, api: Admin, node_id: NodeId, done: str = "") -> Response:
    return _detail(request, api, node_id, notice=NOTICES.get(done))


def _act(
    request: Request,
    api: Api,
    node_id: str,
    path: str,
    done: str,
    json_body: dict | None = None,
    ok: tuple[int, ...] = (200,),
    form: dict[str, str] | None = None,
) -> Response:
    try:
        admin_api.post(api, f"/admin/nodes/{node_id}/{path}", json=json_body, ok=ok)
    except ClientError as exc:
        if exc.status not in SHOWN_STATUSES:
            raise
        return _detail(
            request, api, node_id, error=str(exc), status_code=exc.status or 400, form=form
        )
    return RedirectResponse(f"/nodes/{node_id}?done={done}", status_code=303)


def _refuse(
    request: Request, api: Api, node_id: str, message: str, form: dict[str, str]
) -> Response:
    return _detail(request, api, node_id, error=message, status_code=422, form=form)


@router.post("/nodes/{node_id}/approve")
def approve(request: Request, api: Admin, node_id: NodeId) -> Response:
    return _act(request, api, node_id, "approve", "approved")


@router.post("/nodes/{node_id}/state")
def set_state(
    request: Request, api: Admin, node_id: NodeId, admin_state: Annotated[str, Form()] = ""
) -> Response:
    if admin_state not in ("active", "maintenance"):
        return _refuse(request, api, node_id, "Choose active or maintenance.", {})
    return _act(request, api, node_id, "state", admin_state, {"admin_state": admin_state})


@router.post("/nodes/{node_id}/revoke")
def revoke(
    request: Request, api: Admin, node_id: NodeId, confirm_name: Annotated[str, Form()] = ""
) -> Response:
    try:
        node = admin_api.get(api, f"/admin/nodes/{node_id}")
    except ClientError as exc:
        if exc.status in (404, 422):
            return _detail(request, api, node_id)  # renders the not-found page
        raise
    if confirm_name.strip() != node["name"]:
        return _refuse(
            request,
            api,
            node_id,
            f"Revoke not done: type the node name exactly ({node['name']}) to confirm.",
            {},
        )
    return _act(request, api, node_id, "revoke", "revoked")


@router.post("/nodes/{node_id}/user-code")
def user_code(
    request: Request,
    api: Admin,
    node_id: NodeId,
    allowed: Annotated[str, Form()] = "",
    reason: Annotated[str, Form()] = "",
) -> Response:
    form = {"reason": reason}
    if allowed not in ("true", "false"):
        return _refuse(request, api, node_id, "Choose grant or withdraw.", form)
    if len(reason.strip()) < 3:
        return _refuse(
            request, api, node_id, "A reason of at least 3 characters is required.", form
        )
    return _act(
        request,
        api,
        node_id,
        "user-code",
        "granted" if allowed == "true" else "withdrawn",
        {"allowed": allowed == "true", "reason": reason.strip()[:200]},
        form=form,
    )


audit_router = APIRouter(route_class=_OversizeAware)


_JSON_STRING = re.compile(r'"(?:[^"\\]|\\.)*"?', re.DOTALL)
_MAX_REPORT_DEPTH = 32  # a real report nests a handful of levels


def _too_deep(text: str) -> bool:
    """Whether brackets nest deeper than any report does. Checked before parsing, because
    the depth at which the parser itself gives up differs between platforms."""
    depth = 0
    for char in _JSON_STRING.sub("", text):
        if char in "[{":
            depth += 1
            if depth > _MAX_REPORT_DEPTH:
                return True
        elif char in "]}":
            depth -= 1
    return False


@audit_router.post("/nodes/{node_id}/exposure-audit")
def upload_audit(
    request: Request, api: Admin, node_id: NodeId, report: Annotated[str, Form()] = ""
) -> Response:
    # Pasted JSON, not a file: the web layer's CSRF check reads the token from a form
    # field only for urlencoded bodies (multipart needs a header, which a plain form
    # cannot set), and it caps a field at 16 KiB.
    form = {"report": report}
    if _too_deep(report):
        return _refuse(request, api, node_id, "That JSON is nested too deeply.", form)
    try:
        body: Any = json.loads(report)
    except ValueError:
        return _refuse(request, api, node_id, "That is not valid JSON.", form)
    if not isinstance(body, dict):
        return _refuse(request, api, node_id, "The report must be a JSON object.", form)
    return _act(request, api, node_id, "exposure-audits", "audit", body, ok=(201,), form=form)


router.include_router(audit_router)
