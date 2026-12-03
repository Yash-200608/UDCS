"""Try the pool: submit a built-in demo (catalog) workload."""

from __future__ import annotations

import re
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Form, Request
from starlette.responses import RedirectResponse, Response

from udcs_client.api import Api
from udcs_client.output import ClientError
from udcs_web_common.controller import api_for
from udcs_web_common.pages import render

router = APIRouter()

MIN_UNITS, MAX_UNITS, DEFAULT_UNITS = 1, 10_000_000, 1_200  # ~1 min of CPU units (50 ms each)
MIN_MEMORY, MAX_MEMORY, DEFAULT_MEMORY = 16, 4096, 256
MAX_NAME = 128
TOO_MANY = "You have too many unfinished jobs. Wait for some to finish or cancel one."
REFUSED = "UDCS couldn't accept this job."
_PREFIX = re.compile(r"^submit: HTTP \d+: ")
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")

KINDS = (
    ("cpu", "Processor", "cpu", "Processor work — counts through a sum."),
    ("memory", "Memory", "database", "Uses memory steadily."),
    ("disk", "Disk", "server", "Reads and writes temporary files."),
    ("gpu", "Graphics card", "device-desktop", "Uses a graphics card, when one is available."),
)
KIND_KEYS = {key for key, *_ in KINDS}


def _integer(
    raw: str, low: int, high: int, label: str, unit: str = ""
) -> tuple[int | None, str | None]:
    text = raw.strip().replace(",", "")
    if not re.fullmatch(r"[0-9]{1,12}", text) or not low <= int(text) <= high:
        return None, f"{label} must be a whole number from {low:,} to {high:,}{unit}."
    return int(text), None


def validate(
    kind: str, units: str, memory_mb: str, name: str
) -> tuple[dict | None, dict[str, str]]:
    errors: dict[str, str] = {}
    if kind not in KIND_KEYS:
        errors["kind"] = "Choose one of the four kinds of demo."
    total, problem = _integer(units, MIN_UNITS, MAX_UNITS, "Units")
    if problem:
        errors["units"] = problem
    memory, problem = _integer(memory_mb, MIN_MEMORY, MAX_MEMORY, "Memory", " MB")
    if problem:
        errors["memory_mb"] = problem
    name = name.strip()
    if len(name) > MAX_NAME:
        errors["name"] = f"The name can be at most {MAX_NAME} characters."
    elif _CONTROL.search(name):
        errors["name"] = "The name can't contain control characters."
    if errors:
        return None, errors
    return {"name": name, "kind": kind, "total_units": total, "memory_mb": memory}, errors


def _page(
    request: Request,
    api: Api,
    values: dict[str, Any],
    errors: dict[str, str],
    *,
    problem: str | None = None,
    status_code: int = 200,
) -> Response:
    try:
        user_code = bool(api.deployment().get("user_code_enabled"))
    except ClientError as exc:
        if exc.status == 401:
            raise
        user_code = True  # unknown: don't claim it is switched off
    context = {
        "kinds": KINDS,
        "values": values,
        "errors": errors,
        "problem": problem,
        "user_code_enabled": user_code,
        "limits": {"max_units": MAX_UNITS, "min_memory": MIN_MEMORY, "max_memory": MAX_MEMORY},
    }
    return render(request, "pages/try.html", context, status_code=status_code)


def _defaults() -> dict[str, Any]:
    return {
        "kind": "cpu",
        "units": str(DEFAULT_UNITS),
        "memory_mb": str(DEFAULT_MEMORY),
        "name": "",
    }


@router.get("/pool/try")
def try_page(request: Request, api: Annotated[Api, Depends(api_for)]) -> Response:
    return _page(request, api, _defaults(), {})


@router.post("/pool/try")
def try_submit(
    request: Request,
    api: Annotated[Api, Depends(api_for)],
    kind: Annotated[str, Form()] = "",
    units: Annotated[str, Form()] = "",
    memory_mb: Annotated[str, Form()] = "",
    name: Annotated[str, Form()] = "",
) -> Response:
    # Only these four fields are read: a posted `priority` (or anything else) is ignored.
    values = {
        "kind": kind[:16],
        "units": units[:16],
        "memory_mb": memory_mb[:16],
        "name": name[:300],
    }
    body, errors = validate(kind, units, memory_mb, name)
    if body is None:
        return _page(request, api, values, errors, status_code=422)
    try:
        job = api.submit(body)
    except ClientError as exc:
        if exc.status == 429:
            return _page(request, api, values, {}, problem=TOO_MANY, status_code=429)
        if exc.status == 422:
            detail = _PREFIX.sub("", str(exc)) or REFUSED
            return _page(request, api, values, {}, problem=detail, status_code=422)
        raise
    return RedirectResponse(f"/jobs/{job['id']}", status_code=303)
