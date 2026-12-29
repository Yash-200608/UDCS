"""The jobs list, the job detail page, its two live regions and cancelling a job."""

from __future__ import annotations

import contextlib
import shutil
import threading
import time
import uuid
from collections.abc import AsyncIterator
from datetime import datetime
from pathlib import Path
from typing import Annotated, Any
from urllib.parse import quote, urlencode

import anyio
import httpx
from fastapi import APIRouter, Depends, FastAPI, Query, Request
from starlette.responses import RedirectResponse, Response, StreamingResponse

from udcs_client.api import Api
from udcs_client.output import ClientError, sanitize
from udcs_client.results import check_outputs
from udcs_portal.routes.workspace import editable_manifest, open_workspace
from udcs_portal.viewmodels.job_detail import fact_rows, log_lines, result_panel
from udcs_portal.viewmodels.jobs import job_row, job_rows, log_rows
from udcs_portal.viewmodels.journey import (
    LOG_LINES_MAX,
    SUCCEEDED,
    TERMINAL_STATES,
    build_journey,
    job_facts,
)
from udcs_shared.transfer_http import download_verified
from udcs_web_common.controller import api_for
from udcs_web_common.pages import error_page, render
from udcs_web_common.polling import STOP_POLLING_STATUS, next_delay, poll_rate_limit
from udcs_web_common.sessions import current_session
from udcs_web_common.viewmodels.format import clean_text, format_bytes

DOWNLOAD_DIR = "downloads"
STALE_DOWNLOAD_SECONDS = 3600
CHUNK = 64 * 1024


def sweep_downloads(tmp_dir: Path, now: float) -> int:
    """Delete verified-download temp files older than an hour (a crash or a response that
    never started leaves them). Returns how many went."""
    removed = 0
    for entry in (Path(tmp_dir) / DOWNLOAD_DIR).glob("*.part"):
        try:
            if now - entry.stat().st_mtime > STALE_DOWNLOAD_SECONDS:
                entry.unlink()
                removed += 1
        except OSError:
            continue
    return removed


def _sweep_hook(app: FastAPI, now: datetime) -> None:
    sweep_downloads(Path(app.state.settings.tmp_dir), now.timestamp())


@contextlib.asynccontextmanager
async def _lifespan(app: FastAPI):
    """Registered by including the router: sweep stale downloads at start and on the idle sweep."""
    app.state.sweep_hooks.append(_sweep_hook)
    await anyio.to_thread.run_sync(sweep_downloads, Path(app.state.settings.tmp_dir), time.time())
    yield


router = APIRouter(lifespan=_lifespan)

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
        "succeeded_package": facts.state == SUCCEEDED and facts.is_package,
        "package": job.get("package") if facts.is_package else None,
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
    context["outputs"] = _outputs_view(api, job_id) if context["succeeded_package"] else None
    digest = context["package"]
    package = _tolerant(api.package, digest) if isinstance(digest, str) else None
    context["code_editable"] = editable_manifest(package) is not None
    context["open_project"] = open_workspace(request) if digest else None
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


# -- verified output downloads ---------------------------------------------------------------

NOT_READY = "Output files are available once a package job has succeeded."
UNVERIFIED = "The file did not match its recorded fingerprint, so nothing was sent."


def _outputs_view(api: Api, job_id: str) -> dict[str, Any] | None:
    """The outputs table for a succeeded package job, or None if it can't be read."""
    manifest = _tolerant(api.outputs, job_id)
    if manifest is None:
        return None
    rows = [
        {
            "index": i,
            "path": clean_text(item.path, 1000),
            "size": format_bytes(item.size),
            "short": item.sha256[:12],
            "sha256": item.sha256,
        }
        for i, item in enumerate(manifest.files)
    ]
    return {"rows": rows, "job_id": job_id}


@router.get("/jobs/{job_id}/outputs")
def outputs_page(request: Request, job_id: str, api: Annotated[Api, Depends(api_for)]) -> Response:
    uid = _uuid(job_id)
    if uid is None:
        return _not_found(request)
    job = api.job(uid)
    facts = job_facts(job)
    outputs = _outputs_view(api, uid) if facts.state == SUCCEEDED and facts.is_package else None
    return render(
        request,
        "pages/job_outputs.html",
        {"job_id": uid, "job": job_row(job, now=request.app.state.clock()), "outputs": outputs},
        headers=NO_STORE,
    )


class _Authorized:
    """The shared controller client plus this user's token on each request, so the token
    is never stored in the shared client's headers. Offers what `download_verified` uses."""

    def __init__(self, http: httpx.Client, token: str | None) -> None:
        self._http = http
        self._token = token

    def stream(self, method: str, url: str, *, headers: dict | None = None, **kwargs: Any) -> Any:
        merged = dict(headers or {})
        if self._token:
            merged["Authorization"] = f"Bearer {self._token}"
        return self._http.stream(method, url, headers=merged, **kwargs)


_slots_lock = threading.Lock()


def _slots(request: Request) -> threading.BoundedSemaphore:
    with _slots_lock:
        slots = getattr(request.app.state, "download_slots", None)
        if slots is None:
            limit = request.app.state.settings.max_concurrent_transfers
            slots = request.app.state.download_slots = threading.BoundedSemaphore(limit)
        return slots


def _refused(request: Request, status_code: int, title: str, message: str) -> Response:
    return error_page(request, status_code=status_code, title=title, message=message)


@router.get("/jobs/{job_id}/outputs/{index}")
def output_download(
    request: Request, job_id: str, index: str, api: Annotated[Api, Depends(api_for)]
) -> Response:
    uid = _uuid(job_id)
    if uid is None or not (index.isascii() and index.isdigit() and len(index) < 9):
        return _not_found(request)
    job = api.job(uid)  # another user's job is a 404 from the controller
    facts = job_facts(job)
    if facts.state != SUCCEEDED or not facts.is_package:
        return _refused(request, 409, "No files yet", NOT_READY)
    try:
        manifest = api.outputs(uid)
        if manifest is None:
            return _not_found(request)
        check_outputs(manifest, job, max_bytes=api.policy().max_output_bytes)
    except ClientError as exc:
        if exc.status is not None:  # 401 ends the session; 404 and the rest propagate
            raise
        return _refused(request, 502, "Files not sent", sanitize(exc)[:300])
    position = int(index)
    if position >= len(manifest.files):
        return _not_found(request)
    item = manifest.files[position]
    settings = request.app.state.settings
    directory = Path(settings.tmp_dir) / DOWNLOAD_DIR
    directory.mkdir(parents=True, exist_ok=True)
    if shutil.disk_usage(directory).free < item.size * 2:
        return _refused(
            request, 507, "Not enough space", "The portal has no room to check this file."
        )
    slots = _slots(request)
    if not slots.acquire(blocking=False):
        return _refused(request, 503, "Busy", "Too many downloads are running. Try again shortly.")
    temp = directory / f"{uuid.uuid4().hex}.part"

    done = threading.Lock()
    finished = False

    def finish() -> None:
        nonlocal finished
        with done:
            if finished:
                return
            finished = True
        temp.unlink(missing_ok=True)
        slots.release()

    token = current_session(request).token
    try:
        download_verified(
            _Authorized(request.app.state.http, token),  # type: ignore[arg-type]
            f"/blobs/{item.sha256}",
            item.sha256,
            item.size,
            temp,
        )
        length = temp.stat().st_size
    except (OSError, httpx.HTTPError):  # TransferError and VerificationError are OSErrors
        finish()
        return _refused(request, 502, "File not sent", UNVERIFIED)
    except BaseException:
        finish()
        raise

    async def body() -> AsyncIterator[bytes]:
        # The generator, not the response, owns cleanup: Range handling and early returns
        # in the response class can never skip it. Range/If-Range are ignored (always 200).
        try:
            with temp.open("rb") as handle:
                while chunk := await anyio.to_thread.run_sync(handle.read, CHUNK):
                    yield chunk
        finally:
            finish()

    name = quote(item.path.rsplit("/", 1)[-1], safe="")
    return StreamingResponse(
        body(),
        media_type="application/octet-stream",
        headers={
            "Content-Disposition": f"attachment; filename*=UTF-8''{name}",
            "Content-Length": str(length),
            "Accept-Ranges": "none",
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "no-store",
        },
    )
