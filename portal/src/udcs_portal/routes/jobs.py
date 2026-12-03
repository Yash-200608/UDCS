"""The jobs list, the job detail page, its two live regions and cancelling a job."""

from __future__ import annotations

import uuid
from typing import Annotated, Any
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, Query, Request
from starlette.responses import RedirectResponse, Response

from udcs_client.api import Api
from udcs_client.output import ClientError
from udcs_portal.viewmodels.job_detail import fact_rows, log_lines, result_panel
from udcs_portal.viewmodels.jobs import job_row, job_rows, log_rows
from udcs_portal.viewmodels.journey import (
    LOG_LINES_MAX,
    SUCCEEDED,
    TERMINAL_STATES,
    build_journey,
    job_facts,
)
from udcs_web_common.controller import api_for
from udcs_web_common.pages import error_page, render
from udcs_web_common.polling import STOP_POLLING_STATUS, next_delay, poll_rate_limit
from udcs_web_common.sessions import current_session

router = APIRouter()

PAGE_SIZE = 25
STATE_FILTERS = ("queued", "running", "succeeded", "failed", "cancelled")
NOTICES = {"cancelled": "Job cancelled."}
FINISHED = "This job has already finished."
NO_STORE = {"Cache-Control": "no-store"}
CURSOR_MAX = 200


def _uuid(value: str) -> str | None:
    try:
        return str(uuid.UUID(value))
    except ValueError:
        return None


def _not_found(request: Request) -> Response:
    return error_page(
        request,
        status_code=404,
        title="Not found",
        message="That page or item doesn't exist, or it's no longer there.",
    )


def _tolerant(call: Any, *args: Any, **kwargs: Any) -> Any:
    """The call's result, or None when it fails. A 401 still ends the session."""
    try:
        return call(*args, **kwargs)
    except ClientError as exc:
        if exc.status == 401:
            raise
        return None


# -- the list --------------------------------------------------------------------------------


def _list_url(state: str | None, before: str | None = None) -> str:
    params = {k: v for k, v in (("state", state), ("before", before)) if v}
    return "/jobs" + (f"?{urlencode(params)}" if params else "")


@router.get("/jobs")
def jobs_list(
    request: Request,
    api: Annotated[Api, Depends(api_for)],
    state: Annotated[str | None, Query(max_length=20)] = None,
    before: Annotated[str | None, Query(max_length=CURSOR_MAX)] = None,
) -> Response:
    state = state if state in STATE_FILTERS else None
    try:
        jobs, cursor = api.jobs_page(state=state, limit=PAGE_SIZE, before=before)
    except ClientError as exc:
        if exc.status == 422 and before:  # a stale or mangled cursor: start again
            return RedirectResponse(_list_url(state), status_code=303)
        raise
    rows = job_rows(jobs, now=request.app.state.clock())
    return render(
        request,
        "pages/jobs.html",
        {
            "rows": rows,
            "state": state,
            "filters": [(key, key.capitalize(), _list_url(key)) for key in STATE_FILTERS],
            "all_url": _list_url(None),
            "older_url": _list_url(state, cursor) if cursor else None,
            "newest_url": _list_url(state) if before else None,
        },
    )


# -- the detail page -------------------------------------------------------------------------


def _live_context(request: Request, api: Api, job_id: str) -> dict[str, Any]:
    """Everything the live region shows. Reads the job first: that call reaps leases."""
    now = request.app.state.clock()
    job = api.job(job_id)
    logs = _tolerant(api.logs, job_id, limit=LOG_LINES_MAX)
    logs = logs if isinstance(logs, list) else None
    viewer = current_session(request).user.get("username")
    journey = build_journey(job, logs, now=now, viewer=viewer if isinstance(viewer, str) else None)
    facts = job_facts(job)
    result = None
    result_missing = False
    if facts.state == SUCCEEDED and not facts.is_package:
        payload = _tolerant(api.result, job_id)
        result = result_panel(payload)
        result_missing = result is None
    return {
        "job_id": job_id,
        "job": job_row(job, now=now),
        "journey": journey,
        "facts": fact_rows(job, now=now),
        "result": result,
        "result_missing": result_missing,
        "logs": logs,
        "poll_delay": None,
    }


def _detail_page(
    request: Request,
    api: Api,
    job_id: str,
    *,
    notice: str | None = None,
    notice_error: bool = False,
    status_code: int = 200,
) -> Response:
    context = _live_context(request, api, job_id)
    journey = context["journey"]
    if not journey.terminal:
        fingerprint = journey.fingerprint
        session = current_session(request)
        context["poll_delay"] = next_delay(
            session.poll, f"job:{job_id}", fingerprint, lock=session.poll_lock
        )
    lines = log_lines(log_rows(context["logs"]))
    last = lines[-1].row if lines else None
    context.update(
        {
            "notice": notice,
            "notice_error": notice_error,
            "lines": lines,
            "log_after": max((line.row.id for line in lines), default=0),
            "log_attempt": last.attempt if last and last.attempt > 0 else 1,
            "log_delay": 2 if not journey.terminal else None,
            "log_failed": context["logs"] is None,
        }
    )
    return render(request, "pages/job_detail.html", context, status_code=status_code)


@router.get("/jobs/{job_id}")
def job_detail(
    request: Request,
    job_id: str,
    api: Annotated[Api, Depends(api_for)],
    notice: Annotated[str | None, Query(max_length=20)] = None,
) -> Response:
    uid = _uuid(job_id)
    if uid is None:
        return _not_found(request)
    return _detail_page(request, api, uid, notice=NOTICES.get(notice or ""))


@router.get("/jobs/{job_id}/partials/journey", dependencies=[Depends(poll_rate_limit)])
def journey_partial(
    request: Request, job_id: str, api: Annotated[Api, Depends(api_for)]
) -> Response:
    uid = _uuid(job_id)
    if uid is None:
        return _not_found(request)
    context = _live_context(request, api, uid)
    journey = context["journey"]
    if journey.terminal:
        return render(
            request,
            "partials/job_live.html",
            context,
            status_code=STOP_POLLING_STATUS,
            headers=NO_STORE,
        )
    session = current_session(request)
    context["poll_delay"] = next_delay(
        session.poll, f"job:{uid}", journey.fingerprint, lock=session.poll_lock
    )
    return render(request, "partials/job_live.html", context, headers=NO_STORE)


@router.get("/jobs/{job_id}/partials/logs", dependencies=[Depends(poll_rate_limit)])
def logs_partial(
    request: Request,
    job_id: str,
    api: Annotated[Api, Depends(api_for)],
    after: Annotated[int, Query(ge=0, le=2**62)] = 0,
    att: Annotated[int, Query(ge=0, le=100_000)] = 1,
) -> Response:
    uid = _uuid(job_id)
    if uid is None:
        return _not_found(request)
    job = api.job(uid)  # also reaps expired leases, so the state is current
    terminal = job_facts(job).state in TERMINAL_STATES
    fetched = _tolerant(api.logs, uid, after=after, limit=LOG_LINES_MAX)
    lines = log_lines(log_rows(fetched), att or 1)
    if terminal and not lines:
        return Response(status_code=STOP_POLLING_STATUS, headers=NO_STORE)
    last = lines[-1].row if lines else None
    key = f"logs:{uid}"
    new_after = max([after, *(line.row.id for line in lines)])
    session = current_session(request)
    delay = next_delay(session.poll, key, str(new_after), lock=session.poll_lock)
    return render(
        request,
        "partials/job_logs.html",
        {
            "lines": lines,
            "job_id": uid,
            "log_after": new_after,
            "log_attempt": last.attempt if last and last.attempt > 0 else att or 1,
            "log_delay": delay,
        },
        headers=NO_STORE,
    )


# -- cancelling ------------------------------------------------------------------------------


@router.get("/jobs/{job_id}/cancel")
def cancel_confirm(
    request: Request, job_id: str, api: Annotated[Api, Depends(api_for)]
) -> Response:
    """The confirm page for browsers without JavaScript (the dialog is the normal path)."""
    uid = _uuid(job_id)
    if uid is None:
        return _not_found(request)
    now = request.app.state.clock()
    job = api.job(uid)
    return render(
        request,
        "pages/job_cancel.html",
        {
            "job_id": uid,
            "job": job_row(job, now=now),
            "finished": job_facts(job).state in TERMINAL_STATES,
            "finished_text": FINISHED,
        },
    )


@router.post("/jobs/{job_id}/cancel")
def cancel_submit(request: Request, job_id: str, api: Annotated[Api, Depends(api_for)]) -> Response:
    uid = _uuid(job_id)
    if uid is None:
        return _not_found(request)
    try:
        api.cancel(uid)
    except ClientError as exc:
        if exc.status == 409:  # already finished, or a double submit
            return _detail_page(
                request, api, uid, notice=FINISHED, notice_error=True, status_code=409
            )
        raise
    return RedirectResponse(f"/jobs/{uid}?notice=cancelled", status_code=303)
