"""Projects: what you've run, and a form that builds a `udcs.toml`."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Request
from starlette.responses import Response

from udcs_client.api import Api
from udcs_client.output import ClientError
from udcs_portal.viewmodels.jobs import job_row
from udcs_portal.viewmodels.projects import (
    DATASET_ROWS,
    RESOURCE_CLASSES,
    Outcome,
    build,
    default_values,
    values_from_form,
)
from udcs_web_common.controller import api_for
from udcs_web_common.csrf import FORM_LIMITS
from udcs_web_common.pages import render
from udcs_web_common.viewmodels.format import clean_text

router = APIRouter()

JOB_WINDOW = 500
PROJECT_LIMIT = 100
_DIGEST = re.compile(r"^[0-9a-f]{64}$")
DOWNLOAD_HEADERS = {
    "Content-Disposition": 'attachment; filename="udcs.toml"',
    "X-Content-Type-Options": "nosniff",
    "Cache-Control": "no-store",
}


@dataclass(frozen=True)
class ProjectRow:
    digest: str
    name: str
    version: str
    runs: int
    last_run: Any
    pill: str
    pill_label: str
    pill_icon: str
    href: str | None


def _projects(api: Api, request: Request) -> list[ProjectRow]:
    jobs, _ = api.jobs_page(limit=JOB_WINDOW)  # newest first
    now = request.app.state.clock()
    latest: dict[str, dict] = {}
    runs: dict[str, int] = {}
    for job in jobs:
        digest = job.get("package") if isinstance(job, dict) else None
        if not isinstance(digest, str) or not _DIGEST.fullmatch(digest):
            continue
        runs[digest] = runs.get(digest, 0) + 1
        latest.setdefault(digest, job)
    rows = []
    for digest, job in list(latest.items())[:PROJECT_LIMIT]:
        try:
            package = api.package(digest)
        except ClientError as exc:
            if exc.status == 401:
                raise
            package = None
        manifest = (package or {}).get("manifest") or {}
        row = job_row(job, now=now)
        rows.append(
            ProjectRow(
                digest=digest,
                name=clean_text(manifest.get("name"), 100) or "Unknown project",
                version=clean_text(manifest.get("version"), 64),
                runs=runs[digest],
                last_run=row.created_time,
                pill=row.pill,
                pill_label=row.pill_label,
                pill_icon=row.pill_icon,
                href=row.href,
            )
        )
    return rows


@router.get("/projects")
def projects_page(request: Request, api: Annotated[Api, Depends(api_for)]) -> Response:
    return render(request, "pages/projects.html", {"projects": _projects(api, request)})


def _approved(api: Api, kind: str) -> list[dict[str, str]]:
    return [
        {
            "digest": str(i.get("digest", "")),
            "label": f"{clean_text(i.get('name'), 64)} {clean_text(i.get('version'), 64)}".strip(),
        }
        for i in api.list_packages(kind)
        if _DIGEST.fullmatch(str(i.get("digest", "")))
    ]


def _form(
    request: Request,
    api: Api,
    values: dict[str, Any],
    outcome: Outcome | None = None,
    *,
    status_code: int = 200,
) -> Response:
    context = {
        "values": values,
        "environments": _approved(api, "environment"),
        "datasets": _approved(api, "dataset"),
        "resource_classes": RESOURCE_CLASSES,
        "dataset_rows": range(DATASET_ROWS),
        "errors": outcome.errors if outcome else {},
        "summary": outcome.summary if outcome else [],
        "preview": outcome.text if outcome and outcome.ok else "",
        "dependencies": outcome.dependencies if outcome else None,
    }
    return render(request, "pages/projects_new.html", context, status_code=status_code)


@router.get("/projects/new")
def new_project(request: Request, api: Annotated[Api, Depends(api_for)]) -> Response:
    return _form(request, api, default_values())


async def _submitted(request: Request) -> dict[str, str]:
    form = await request.form(**FORM_LIMITS)
    return {k: v for k, v in form.items() if isinstance(v, str)}


@router.post("/projects/new/preview")
async def preview(request: Request, api: Annotated[Api, Depends(api_for)]) -> Response:
    values = values_from_form(await _submitted(request))
    outcome = build(values, api)
    return _form(request, api, values, outcome, status_code=200 if outcome.ok else 422)


@router.post("/projects/new/udcs.toml")
async def download(request: Request, api: Annotated[Api, Depends(api_for)]) -> Response:
    values = values_from_form(await _submitted(request))
    outcome = build(values, api)
    if not outcome.ok:
        return _form(request, api, values, outcome, status_code=422)
    return Response(
        outcome.text.encode("utf-8"),
        media_type="text/plain; charset=utf-8",
        headers=DOWNLOAD_HEADERS,
    )
