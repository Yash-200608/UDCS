"""Open a project folder: streamed upload into a per-session workspace, the check report,
dependencies, register, submit and discard (W3 Task 2). A workspace can also be written in
the browser (`/projects/write`): one `main.py` and a generated `udcs.toml`, which then go
through the same report, register and submit. The portal stores that code; it never
imports, compiles or runs it.

SECURITY-CRITICAL: see `udcs_portal.workspace` for the name rules. This module adds the
transport rules:

* the upload route parses multipart itself, with python-multipart's streaming parser, and
  writes each part to disk as it arrives; `request.form()` is never used for it (it would
  spool every part and the app-wide form limits forbid files);
* the CSRF token is the `X-CSRF-Token` header (JavaScript) or the first multipart field
  `csrf` (plain form). No file part is opened before one of them is valid;
* the caps from `GET /packages/policy` are enforced while bytes arrive and the first
  overflow aborts the upload and deletes the partial workspace;
* uploads run under a non-blocking semaphore (`max_concurrent_transfers`), at most one
  per session, with an overall deadline and an idle-gap limit;
* the routes that take code (`/projects/write`, `/projects/w/{wid}/code`) accept bodies
  larger than the app-wide form limit, so they read the form themselves (`_code_form`):
  signed in first, then a bounded parse, then the CSRF token, before any side effect. The
  file they write is always called `main.py`; no name comes from the browser;
* every file-system step (parsing writes, deletes) runs in a worker thread, never on the
  event loop.

Nothing here logs file contents, file names or tokens.
"""

from __future__ import annotations

import os
import re
import shutil
import threading
import time
import uuid
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Annotated, Any

import anyio
import httpx
from fastapi import APIRouter, FastAPI, Form, Request
from pydantic import ValidationError
from python_multipart.exceptions import FormParserError
from python_multipart.multipart import MultipartParser, parse_options_header
from starlette.concurrency import run_in_threadpool
from starlette.responses import RedirectResponse, Response

from udcs_client.api import Api
from udcs_client.check import Report, check_offline, check_online
from udcs_client.output import ClientError, Exit
from udcs_client.spec import SPEC_FILENAME, ProjectSpec, SpecError, load_spec, write_spec
from udcs_portal.routes.pool import DEFAULT_MEMORY, MAX_MEMORY, MIN_MEMORY, _integer
from udcs_portal.viewmodels.projects import build, default_values
from udcs_portal.viewmodels.starter import STARTER
from udcs_portal.workspace import (
    WID,
    Limits,
    UploadRefused,
    Workspace,
    release_space,
    remove_workspace,
    reserve_space,
    shown,
    sweep_workspaces,
)
from udcs_shared.packages import Limits as JobLimits
from udcs_shared.packages import PackageManifest
from udcs_shared.protection import WorkloadClass
from udcs_shared.transfer import TransferError
from udcs_shared.transfer_http import ChunkedUploader, download_verified, owned_blobs
from udcs_web_common.controller import api_for
from udcs_web_common.csrf import (
    FORM_FIELD,
    FORM_LIMITS,
    HEADER,
    URLENCODED,
    CsrfRejected,
    token_in_body,
    token_valid,
)
from udcs_web_common.logging import get_logger
from udcs_web_common.pages import error_page, render
from udcs_web_common.sessions import Session, current_session
from udcs_web_common.viewmodels.format import clean_text
from udcs_web_common.viewmodels.format import format_bytes as human_bytes

logger = get_logger("udcs.portal.workspace")

# The route-level body cap (the app-wide one is 64 KiB). It is only the outer belt: the
# policy's caps are enforced while streaming and a declared length over them is refused
# before a byte is read. A deployment whose max_package_bytes exceeds this needs a bigger
# value here.
UPLOAD_BODY_LIMIT = 4 * 2**30
PER_FILE_OVERHEAD = 2048  # multipart boundary and headers, per file
BODY_SLACK = 64 * 1024
MAX_HEADER_BYTES = 4096
MAX_CSRF_BYTES = 512
UPLOAD_IDLE_SECONDS = 60.0  # no bytes for this long: the upload is stopped
_USER_CAP_TEXT = "You already hold too many uploaded files ({} in total); discard one first"
_ENDED_TEXT = "Your session ended before the upload finished"
H9_TEXT = (
    "Running user code is turned off on this deployment until the lab-image security "
    "review and administrator node-eligibility controls are complete. No job was created."
)
EXPIRED_TEXT = (
    "This project was removed from the server, so nothing was saved. Your code is still "
    "below: check the settings and create the project again."
)
_DISPOSITION = re.compile(r'^form-data((?:;\s*(?:name|filename)="[^"]*")*)$')
_PARAM = re.compile(r';\s*(name|filename)="([^"]*)"')
_PIN_LINES_MAX = 500
_DIGEST = re.compile(r"^[0-9a-f]{64}$")
CODE_FILE = "main.py"  # the only file name the code pages ever write
CODE_MAX_BYTES = 256 * 1024
# Form encoding turns one byte into at most three; the rest is for the other fields.
CODE_BODY_LIMIT = 3 * CODE_MAX_BYTES + BODY_SLACK
CODE_FORM_LIMITS = {"max_files": 0, "max_fields": 20, "max_part_size": CODE_BODY_LIMIT}
WRITE_CLASSES = (("gpu", "GPU"), ("cpu", "CPU"))

router_lock = threading.Lock()
_swap_lock = threading.Lock()


# -- plumbing ------------------------------------------------------------------------------


def _base(request: Request) -> Path:
    return Path(request.app.state.settings.tmp_dir)


def _slots(request: Request) -> threading.BoundedSemaphore:
    """One semaphore per app, sized from settings.max_concurrent_transfers."""
    app = request.app
    with router_lock:
        slots = getattr(app.state, "upload_slots", None)
        if slots is None:
            slots = threading.BoundedSemaphore(app.state.settings.max_concurrent_transfers)
            app.state.upload_slots = slots
        return slots


def _user_key(session: Session) -> str:
    return str(session.user.get("id") or session.user.get("username") or session.sid)


def _ledger(app: FastAPI) -> dict[str, tuple[str, int]]:
    """wid -> (user, bytes) for every live workspace; guarded by `router_lock`."""
    with router_lock:
        ledger = getattr(app.state, "workspace_ledger", None)
        if ledger is None:
            ledger = app.state.workspace_ledger = {}
        return ledger


def _held_by_others(app: FastAPI, session: Session) -> int:
    """Bytes of workspaces held by this user's sessions, except this session's own (an
    upload replaces it)."""
    user = _user_key(session)
    ledger = _ledger(app)
    with router_lock:
        return sum(
            size for wid, (who, size) in ledger.items() if who == user and wid != session.workspace
        )


def _memories(app: FastAPI) -> dict[str, str]:
    """wid -> the job memory chosen for it (udcs.toml has no such setting); guarded by
    `router_lock`."""
    with router_lock:
        memories = getattr(app.state, "workspace_memory", None)
        if memories is None:
            memories = app.state.workspace_memory = {}
        return memories


def _remember_memory(app: FastAPI, wid: str, memory_mb: int) -> None:
    memories = _memories(app)
    with router_lock:
        memories[wid] = str(memory_mb)


def _forget(app: FastAPI, wid: str | None) -> None:
    if wid:
        ledger, memories = _ledger(app), _memories(app)
        with router_lock:
            ledger.pop(wid, None)
            memories.pop(wid, None)


def _swap_in(app: FastAPI, session: Session, workspace: Workspace) -> str | None:
    """Make `workspace` the session's own, in a single step; returns the one it replaces."""
    with _swap_lock:
        previous, session.workspace = session.workspace, workspace.wid
        ledger = _ledger(app)
        with router_lock:
            ledger[workspace.wid] = (_user_key(session), workspace.total)
    return previous


def _swap_out(app: FastAPI, session: Session, workspace: Workspace) -> None:
    """Undo `_swap_in` for a session that ended meanwhile."""
    with _swap_lock:
        if session.workspace == workspace.wid:
            session.workspace = None
    _forget(app, workspace.wid)


def _session_live(request: Request, session: Session) -> bool:
    store = request.app.state.store
    return store.get(session.sid, request.app.state.clock(), touch=False) is not None


async def _timed_stream(stream, *, idle: float, deadline: float):
    """Yield the body's chunks; refuse (408) if no bytes arrive for `idle` seconds or the
    whole body takes longer than `deadline` seconds."""
    started = time.monotonic()
    iterator = stream.__aiter__()
    while True:
        remaining = deadline - (time.monotonic() - started)
        if remaining <= 0:
            raise UploadRefused("The upload was too slow and was stopped", 408)
        try:
            with anyio.fail_after(min(idle, remaining)):
                chunk = await iterator.__anext__()
        except StopAsyncIteration:
            return
        except TimeoutError:
            raise UploadRefused("The upload was too slow and was stopped", 408) from None
        yield chunk


async def _delete(workspace: Workspace) -> None:
    with anyio.CancelScope(shield=True):  # still runs when the request was cancelled
        await run_in_threadpool(workspace.delete)


def _active(request: Request) -> set[str]:
    """Session ids with an upload in progress; guarded by `router_lock`."""
    app = request.app
    with router_lock:
        active = getattr(app.state, "uploads_active", None)
        if active is None:
            active = app.state.uploads_active = set()
        return active


def _end_session(app: FastAPI, session: Session) -> None:
    wid, session.workspace = session.workspace, None
    _forget(app, wid)
    remove_workspace(Path(app.state.settings.tmp_dir), wid)


def _sweep(app: FastAPI, now: datetime) -> None:
    sweep_workspaces(Path(app.state.settings.tmp_dir), now)


@asynccontextmanager
async def _lifespan(app: FastAPI):
    """Registered by including the router: delete a session's workspace whenever the
    session ends (sign-out, idle sweep, eviction, shutdown), sweep orphans on the idle
    sweep, and remove every workspace on shutdown."""
    app.state.store.ended_hooks.append(lambda session: _end_session(app, session))
    app.state.sweep_hooks.append(_sweep)
    try:
        yield
    finally:
        # Every workspace goes on shutdown (sessions do not survive a restart). The
        # sessions themselves are ended, and their tokens logged out, by the app.
        sweep_workspaces(Path(app.state.settings.tmp_dir), datetime.now(UTC), timedelta(0))


router = APIRouter(lifespan=_lifespan)


def _workspace_for(request: Request, wid: str, session: Session) -> Workspace | None:
    if not WID.match(wid) or session.workspace != wid:
        return None
    return Workspace.open(_base(request), wid)


def _not_found(request: Request) -> Response:
    return error_page(
        request,
        status_code=404,
        title="Not found",
        message="That upload doesn't exist, or it has been removed. Open the folder again.",
    )


def _refusal(request: Request, exc: UploadRefused) -> Response:
    return error_page(
        request,
        status_code=exc.status,
        title="Upload refused",
        message="Nothing was kept from this upload.",
        detail=clean_text(exc.reason, 400),
    )


class _Bearer:
    """The shared controller client plus this user's token on every call: what
    `ChunkedUploader` (post, put, get) and `download_verified` (stream) need, without the
    token ever living in the shared client's headers."""

    def __init__(self, http: httpx.Client, token: str) -> None:
        self._http = http
        self._token = token

    def _with_auth(self, kwargs: dict[str, Any]) -> dict[str, Any]:
        headers = dict(kwargs.get("headers") or {})
        headers["Authorization"] = f"Bearer {self._token}"
        return {**kwargs, "headers": headers}

    def post(self, url: str, **kwargs: Any) -> httpx.Response:
        return self._http.post(url, **self._with_auth(kwargs))

    def put(self, url: str, **kwargs: Any) -> httpx.Response:
        return self._http.put(url, **self._with_auth(kwargs))

    def get(self, url: str, **kwargs: Any) -> httpx.Response:
        return self._http.get(url, **self._with_auth(kwargs))

    def stream(self, method: str, url: str, **kwargs: Any) -> Any:
        return self._http.stream(method, url, **self._with_auth(kwargs))


# -- the streaming multipart reader --------------------------------------------------------


@dataclass
class _Reader:
    """Callbacks for MultipartParser. Raises UploadRefused or CsrfRejected from inside a
    callback; the exception propagates out of `parser.write`."""

    request: Request
    workspace: Workspace
    csrf_ok: bool
    _field: bytearray = field(default_factory=bytearray)
    _value: bytearray = field(default_factory=bytearray)
    _headers: dict[str, bytes] = field(default_factory=dict)
    _header_bytes: int = 0
    _part: Any = None
    _is_csrf: bool = False
    _is_file: bool = False

    def callbacks(self) -> dict[str, Any]:
        return {
            "on_part_begin": self.on_part_begin,
            "on_header_field": self.on_header_field,
            "on_header_value": self.on_header_value,
            "on_header_end": self.on_header_end,
            "on_headers_finished": self.on_headers_finished,
            "on_part_data": self.on_part_data,
            "on_part_end": self.on_part_end,
        }

    def on_part_begin(self) -> None:
        self._headers = {}
        self._header_bytes = 0
        self._field = bytearray()
        self._value = bytearray()
        self._part = None
        self._is_csrf = self._is_file = False

    def _count(self, n: int) -> None:
        self._header_bytes += n
        if self._header_bytes > MAX_HEADER_BYTES:
            raise UploadRefused("a part header is too long")

    def on_header_field(self, data: bytes, start: int, end: int) -> None:
        self._count(end - start)
        self._field += data[start:end]

    def on_header_value(self, data: bytes, start: int, end: int) -> None:
        self._count(end - start)
        self._value += data[start:end]

    def on_header_end(self) -> None:
        key = bytes(self._field).decode("latin-1").lower()
        if key in self._headers:
            raise UploadRefused("a part header appears twice")
        self._headers[key] = bytes(self._value)
        self._field = bytearray()
        self._value = bytearray()

    def on_headers_finished(self) -> None:
        raw = self._headers.get("content-disposition")
        if raw is None:
            raise UploadRefused("a part has no Content-Disposition header")
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            raise UploadRefused("a file name is not valid UTF-8") from None
        if not _DISPOSITION.match(text):
            raise UploadRefused("a part has a malformed Content-Disposition header")
        params: dict[str, str] = {}
        for key, value in _PARAM.findall(text):
            if key in params:
                raise UploadRefused("a part header repeats a parameter")
            params[key] = value
        if "filename" in params:
            if not self.csrf_ok:  # nothing is written before the token is valid
                raise CsrfRejected("file part before a valid csrf field")
            self._is_file = True
            self._part = self.workspace.begin(params["filename"])
        elif params.get("name") == "csrf":
            self._is_csrf = True
        else:
            raise UploadRefused("the form has a field this page does not accept")

    def on_part_data(self, data: bytes, start: int, end: int) -> None:
        if self._is_file:
            self._part.write(data[start:end])
        elif self._is_csrf:
            self._value += data[start:end]
            if len(self._value) > MAX_CSRF_BYTES:
                raise CsrfRejected("csrf field too long")

    def on_part_end(self) -> None:
        if self._is_file:
            self._part.close()
            self._part = None
        elif self._is_csrf:
            token = bytes(self._value).decode("utf-8", "replace")
            if not token_valid(self.request, token):
                raise CsrfRejected("wrong csrf field")
            self.csrf_ok = True


async def _receive(request: Request, session: Session, api: Api) -> Response:
    base = _base(request)
    app = request.app
    settings = app.state.settings
    policy = await run_in_threadpool(api.policy)
    limits = Limits.from_policy(policy)
    budget = limits.max_package_bytes + limits.max_files * PER_FILE_OVERHEAD + BODY_SLACK
    declared = request.headers.get("content-length")
    length = int(declared) if declared is not None and declared.isdigit() else None
    if length is not None and length > budget:
        raise UploadRefused(
            f"the upload is larger than this deployment accepts "
            f"({human_bytes(limits.max_package_bytes)} of files)",
            413,
        )
    media, options = parse_options_header(request.headers.get("content-type", ""))
    boundary = options.get(b"boundary")
    if media != b"multipart/form-data" or not boundary:
        raise UploadRefused("the upload must be a multipart form")
    per_user = settings.workspace_bytes_per_user
    others = _held_by_others(app, session)
    if length is not None and others + min(length, limits.max_package_bytes) > per_user:
        raise UploadRefused(_USER_CAP_TEXT.format(human_bytes(per_user)), 413)
    reserved = await run_in_threadpool(reserve_space, base, limits, length)
    try:
        workspace = await run_in_threadpool(Workspace.create, base, limits)
        try:
            reader = _Reader(request, workspace, csrf_ok="x-csrf-token" in request.headers)
            parser = MultipartParser(boundary, reader.callbacks(), max_size=budget)
            received = 0
            try:
                async for chunk in _timed_stream(
                    request.stream(),
                    idle=UPLOAD_IDLE_SECONDS,
                    deadline=settings.upload_deadline_seconds,
                ):
                    received += len(chunk)
                    if received > budget:
                        raise UploadRefused(
                            "the upload is larger than this deployment accepts", 413
                        )
                    if not _session_live(request, session):
                        raise UploadRefused(_ENDED_TEXT, 409)
                    await run_in_threadpool(parser.write, chunk)
                await run_in_threadpool(parser.finalize)
            except FormParserError:
                raise UploadRefused("the upload is not a well-formed multipart form") from None
            if not reader.csrf_ok:
                raise CsrfRejected("no csrf field")
            if workspace.count == 0:
                raise UploadRefused("no files were sent")
            if others + workspace.total > per_user:
                raise UploadRefused(_USER_CAP_TEXT.format(human_bytes(per_user)), 413)
        except BaseException:
            await _delete(workspace)  # also on CsrfRejected, a dropped connection, cancellation
            raise
        previous = _swap_in(app, session, workspace)
        if previous and previous != workspace.wid:
            _forget(app, previous)
            await run_in_threadpool(remove_workspace, base, previous)
        if not _session_live(request, session):  # it ended while we were storing
            _swap_out(app, session, workspace)
            await _delete(workspace)
            raise UploadRefused(_ENDED_TEXT, 409)
    finally:
        release_space(reserved)
    return RedirectResponse(f"/projects/w/{workspace.wid}", status_code=303)


# -- open and upload -----------------------------------------------------------------------


@router.get("/projects/open")
def open_page(request: Request) -> Response:
    session = current_session(request)
    api = api_for(request)
    policy = api.policy()
    return render(
        request,
        "pages/workspace_open.html",
        {
            "max_files": policy.max_files,
            "max_file": human_bytes(policy.max_file_bytes),
            "max_total": human_bytes(policy.max_package_bytes),
            "current": session.workspace
            if session.workspace and Workspace.open(_base(request), session.workspace)
            else None,
        },
    )


@router.post("/projects/open", max_body_size=UPLOAD_BODY_LIMIT)
@token_in_body
async def open_upload(request: Request) -> Response:
    session = current_session(request)
    api = api_for(request)
    active = _active(request)
    with router_lock:
        busy = session.sid in active
        if not busy:
            active.add(session.sid)
    if busy:
        return error_page(
            request,
            status_code=429,
            title="Busy",
            message="You already have an upload in progress",
        )
    try:
        slots = _slots(request)
        if not slots.acquire(blocking=False):
            return error_page(
                request,
                status_code=503,
                title="Busy",
                message="Too many uploads right now, try again shortly.",
            )
        try:
            return await _receive(request, session, api)
        except UploadRefused as exc:
            return _refusal(request, exc)
        finally:
            slots.release()
    finally:
        with router_lock:
            active.discard(session.sid)


# -- the report ----------------------------------------------------------------------------


# The CLI's checks are reused verbatim; a few of their messages name CLI commands,
# which mean nothing here, so those are reworded for the portal (same meaning).
_PORTAL_WORDING = {
    "running user code is turned off on this deployment; `udcs submit` will upload and "
    "register the package but create no job": (
        "Running your own code is turned off on this deployment. Register still works; "
        "Submit creates no job."
    ),
}


def _scrub(text: str, workspace: Workspace) -> str:
    """Hide the server's workspace path in the CLI's messages."""
    for variant in {str(workspace.root), workspace.root.as_posix(), str(workspace.project_dir())}:
        text = text.replace(variant, "the project")
    text = _PORTAL_WORDING.get(text, text)
    return clean_text(text, 400)


def _check(workspace: Workspace, api: Api) -> Report:
    report = check_offline(workspace.project_dir())
    return check_online(report, api)


def _picker(items: list[dict]) -> list[dict[str, str]]:
    return [
        {
            "digest": str(item.get("digest", "")),
            "name": clean_text(item.get("name"), 100),
            "label": f"{clean_text(item.get('name'), 60)} {clean_text(item.get('version'), 30)}",
        }
        for item in items
        if isinstance(item.get("digest"), str)
    ]


GPU_MEMORY = MAX_MEMORY


def _job_memory(spec: ProjectSpec | None) -> int:
    """A GPU library does not load in the small memory an ordinary job is given. The job
    stays queued until a node can lend UDCS this much, so the researcher can lower it."""
    gpu = spec is not None and spec.project.resource_class == WorkloadClass.GPU
    return GPU_MEMORY if gpu else DEFAULT_MEMORY


def _report_page(
    request: Request,
    workspace: Workspace,
    api: Api,
    *,
    report: Report | None = None,
    status_code: int = 200,
    notice: str | None = None,
    registered: str | None = None,
    edit_problems: list[str] | None = None,
    form: dict[str, Any] | None = None,
    memory_mb: str | None = None,
    memory_error: str | None = None,
    code: str | None = None,
    code_error: str | None = None,
) -> Response:
    report = report or _check(workspace, api)
    if code is None:
        code = _read_code(workspace)
    if memory_mb is None:
        memory_mb = _memories(request.app).get(workspace.wid)
    flagged = [p for p in report.problems if "(heuristic, not a guarantee" in p]
    problems = [p for p in report.problems if p not in flagged]
    if report.manifest is not None:
        listing = [(f.path, f.size) for f in report.manifest.files]
    else:
        listing = workspace.files()
    total = sum(size for _, size in listing)
    spec = report.spec
    environments = _picker(api.list_packages("environment"))
    datasets = _picker(api.list_packages("dataset"))
    chosen = {d.digest: d.name for d in spec.datasets} if spec is not None else {}
    values = form or {
        "environment": (spec.environment.digest or "") if spec is not None else "",
        "requirements": "\n".join(spec.environment.requirements) if spec is not None else "",
        "datasets": chosen,
    }
    known = {d["digest"] for d in datasets}
    extra = [
        {"digest": digest, "name": name, "label": name + " (not in the approved list)"}
        for digest, name in values["datasets"].items()
        if digest not in known
    ]
    context = {
        "wid": workspace.wid,
        "ok": report.ok,
        "name": clean_text(spec.project.name, 100) if spec is not None else None,
        "file_count": len(listing),
        "total": human_bytes(total),
        "files": [{"path": clean_text(p, 240), "size": human_bytes(s)} for p, s in listing[:200]],
        "more_files": max(0, len(listing) - 200),
        "largest": [
            {"path": clean_text(p, 240), "size": human_bytes(s)} for p, s in report.largest()
        ],
        "problems": [_scrub(p, workspace) for p in problems],
        "flagged": [_scrub(p, workspace) for p in flagged],
        "warnings": [_scrub(p, workspace) for p in report.warnings],
        "notices": [_scrub(p, workspace) for p in report.notices],
        "excluded": sorted(report.excluded.items()),
        "user_code_enabled": bool(report.user_code_enabled),
        "h9": H9_TEXT,
        "notice": notice,
        "registered": registered,
        "edit_problems": [clean_text(p, 300) for p in (edit_problems or [])],
        "environments": environments,
        "datasets": [*datasets, *extra],
        "values": values,
        "can_edit": spec is not None,
        "memory_mb": memory_mb if memory_mb is not None else str(_job_memory(spec)),
        "memory_error": memory_error,
        "code": code,
        "code_error": code_error,
        "code_max": human_bytes(CODE_MAX_BYTES),
        "idle_minutes": request.app.state.settings.idle_minutes,
    }
    return render(request, "pages/workspace.html", context, status_code=status_code)


@router.get("/projects/w/{wid}")
def report_page(request: Request, wid: str) -> Response:
    session = current_session(request)
    workspace = _workspace_for(request, wid, session)
    if workspace is None:
        return _not_found(request)
    return _report_page(request, workspace, api_for(request))


# -- writing code in the browser ------------------------------------------------------------


async def _code_form(request: Request) -> dict[str, str]:
    """The text fields of a code form. The routes are `token_in_body` because the app-wide
    check would parse the body under limits too small for code; so the token is checked
    here, before the caller does anything. The caller has already required a session."""
    in_header = HEADER in request.headers  # then `csrf_protect` has checked it
    media = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
    if not in_header and media != URLENCODED:
        raise CsrfRejected("code form is not urlencoded")
    form = await request.form(**CODE_FORM_LIMITS)
    fields = {key: value for key, value in form.items() if isinstance(value, str)}
    if not in_header and not token_valid(request, fields.get(FORM_FIELD)):
        raise CsrfRejected("missing or wrong token")
    return fields


def _clean_code(text: str) -> tuple[bytes, str | None]:
    """The bytes to store for submitted code, or why it is refused. Browsers send a text
    area's line ends as CRLF; the file gets LF."""
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    if not text.strip():
        return b"", "Write some code first."
    if "\x00" in text:
        return b"", "The code contains a NUL character, which Python does not accept."
    if not text.endswith("\n"):
        text += "\n"
    try:
        data = text.encode("utf-8")
    except UnicodeEncodeError:
        return b"", "The code contains characters that cannot be stored as UTF-8."
    if len(data) > CODE_MAX_BYTES:
        return b"", (
            f"The code is {human_bytes(len(data))}; this page accepts at most "
            f"{human_bytes(CODE_MAX_BYTES)}. Upload a project folder instead."
        )
    return data, None


def _read_code(workspace: Workspace) -> str | None:
    """The code, if this project is one the code page can edit: exactly `main.py` and
    `udcs.toml`, with text of an editable size. Otherwise None (no editor is shown)."""
    files = dict(workspace.files())
    if set(files) != {CODE_FILE, SPEC_FILENAME} or files[CODE_FILE] > CODE_MAX_BYTES:
        return None
    try:
        text = (workspace.project_dir() / CODE_FILE).read_bytes().decode("utf-8")
    except (OSError, UnicodeDecodeError):
        return None
    return None if "\x00" in text else text


def _create_written(
    request: Request, session: Session, api: Api, spec: ProjectSpec, data: bytes
) -> str:
    """A new workspace holding `main.py` and udcs.toml, under the upload's own caps; it
    replaces the session's current one. Raises UploadRefused or SpecError."""
    app, base = request.app, _base(request)
    limits = Limits.from_policy(api.policy())
    per_user = app.state.settings.workspace_bytes_per_user
    if _held_by_others(app, session) + len(data) > per_user:
        raise UploadRefused(_USER_CAP_TEXT.format(human_bytes(per_user)), 413)
    reserved = reserve_space(base, limits, len(data))
    try:
        workspace = Workspace.create(base, limits)
        try:
            workspace.write_stream(CODE_FILE, [data])
            write_spec(workspace.root / SPEC_FILENAME, spec)
            load_spec(workspace.root / SPEC_FILENAME)
        except BaseException:
            workspace.delete()
            raise
        previous = _swap_in(app, session, workspace)
        if previous and previous != workspace.wid:
            _forget(app, previous)
            remove_workspace(base, previous)
        if not _session_live(request, session):
            _swap_out(app, session, workspace)
            workspace.delete()
            raise UploadRefused(_ENDED_TEXT, 409)
    finally:
        release_space(reserved)
    return workspace.wid


def _replace_code(
    request: Request, session: Session, api: Api, workspace: Workspace, data: bytes
) -> None:
    """Replace `main.py` atomically, under the same caps. The new file is built in a
    workspace of its own, so a crash leaves nothing the hourly sweep does not remove."""
    app, base = request.app, _base(request)
    limits = Limits.from_policy(api.policy())
    per_user = app.state.settings.workspace_bytes_per_user
    if _held_by_others(app, session) + len(data) > per_user:
        raise UploadRefused(_USER_CAP_TEXT.format(human_bytes(per_user)), 413)
    reserved = reserve_space(base, limits, len(data))
    try:
        scratch = Workspace.create(base, limits)
        try:
            scratch.write_stream(CODE_FILE, [data])
            os.replace(scratch.root / CODE_FILE, workspace.project_dir() / CODE_FILE)
            os.utime(workspace.root)  # the hour counts from the last save
        except OSError:
            raise UploadRefused("The code could not be saved. Try again.", 503) from None
        finally:
            scratch.delete()
    finally:
        release_space(reserved)
    ledger = _ledger(app)
    with router_lock:
        if workspace.wid in ledger:
            ledger[workspace.wid] = (_user_key(session), len(data))


def _write_values(form: dict[str, str]) -> dict[str, str]:
    """The submitted fields, bounded, as the page shows them again."""
    return {
        "name": form.get("name", "").strip()[:200],
        "resource_class": form.get("resource_class", "gpu").strip()[:16],
        "environment": form.get("environment", "").strip()[:100],
        "dataset": form.get("dataset", "").strip()[:100],
        "dataset_name": form.get("dataset_name", "").strip()[:200],
        "memory_mb": form.get("memory_mb", "").strip()[:16],
        "code": form.get("code", ""),
    }


def _write_page(
    request: Request,
    api: Api,
    values: dict[str, str] | None = None,
    errors: dict[str, str] | None = None,
    *,
    problem: str | None = None,
    status_code: int = 200,
) -> Response:
    environments = _picker(api.list_packages("environment"))
    if values is None:
        torch = [e["digest"] for e in environments if "torch" in e["name"].casefold()]
        values = {**_write_values({}), "name": "my-project", "code": STARTER}
        values["environment"] = torch[0] if torch else ""
    current = current_session(request).workspace
    context = {
        "values": values,
        "errors": errors or {},
        "problem": problem,
        "environments": environments,
        "datasets": _picker(api.list_packages("dataset")),
        "resource_classes": WRITE_CLASSES,
        "memory_hint": (
            f"{MIN_MEMORY} to {MAX_MEMORY:,}. Blank means {GPU_MEMORY:,} for GPU and "
            f"{DEFAULT_MEMORY} for CPU. The job waits until a PC can lend UDCS this much."
        ),
        "code_max": human_bytes(CODE_MAX_BYTES),
        "idle_minutes": request.app.state.settings.idle_minutes,
        "runtime_minutes": JobLimits().max_runtime_seconds // 60,
        "user_code_enabled": bool(api.deployment().get("user_code_enabled")),
        "current": current if Workspace.open(_base(request), current) else None,
    }
    return render(request, "pages/write.html", context, status_code=status_code)


@router.get("/projects/write")
def write_page(request: Request) -> Response:
    return _write_page(request, api_for(request))


def _written_spec(values: dict[str, str], api: Api) -> tuple[ProjectSpec | None, dict[str, str]]:
    """The project's spec, by the same rules as the "New project" form, or the errors by
    field. The Python version is the chosen environment's, as `udcs env use` sets it."""
    fields = default_values()
    fields.update(
        name=values["name"],
        resource_class=values["resource_class"],
        environment=values["environment"],
        script=CODE_FILE,
        include=CODE_FILE,
    )
    environment = _approved(api, values["environment"], "environment")
    if environment is not None and environment.python:
        fields["python"] = environment.python
    if values["dataset"]:
        name = values["dataset_name"]
        if not name:
            dataset = _approved(api, values["dataset"], "dataset")
            name = dataset.name if dataset is not None else "data"
        fields["datasets"][0] = {"digest": values["dataset"], "name": name}
    outcome = build(fields, api)
    renamed = {"dataset_0": "dataset", "dataset_name_0": "dataset_name", "python": "environment"}
    errors = {renamed.get(key, key): text for key, text in outcome.errors.items()}
    if values["resource_class"] not in dict(WRITE_CLASSES):
        errors["resource_class"] = "Choose GPU or CPU."
    if outcome.summary and not errors:
        errors["name"] = outcome.summary[0]
    return (None if errors else outcome.spec), errors


@router.post("/projects/write", max_body_size=CODE_BODY_LIMIT)
@token_in_body
async def write_submit(request: Request) -> Response:
    session = current_session(request)
    api = api_for(request)
    values = _write_values(await _code_form(request))

    def work() -> Response:
        spec, errors = _written_spec(values, api)
        data, problem = _clean_code(values["code"])
        if problem:
            errors["code"] = problem
        memory = None
        if values["memory_mb"]:
            memory, problem = _integer(values["memory_mb"], MIN_MEMORY, MAX_MEMORY, "Memory", " MB")
            if problem:
                errors["memory_mb"] = problem
        if errors or spec is None:
            return _write_page(request, api, values, errors, status_code=400)
        try:
            wid = _create_written(request, session, api, spec, data)
        except UploadRefused as exc:
            return _write_page(
                request, api, values, problem=clean_text(exc.reason, 400), status_code=exc.status
            )
        if memory is not None:
            _remember_memory(request.app, wid, memory)
        return RedirectResponse(f"/projects/w/{wid}", status_code=303)

    return await run_in_threadpool(work)


@router.post("/projects/w/{wid}/code", max_body_size=CODE_BODY_LIMIT)
@token_in_body
async def save_code(request: Request, wid: str) -> Response:
    session = current_session(request)
    api = api_for(request)
    if not WID.match(wid) or session.workspace != wid:
        return _not_found(request)
    form = await _code_form(request)
    code = form.get("code", "")

    def work() -> Response:
        workspace = _workspace_for(request, wid, session)
        if workspace is None:  # this session's own project, swept: do not lose the code
            values = {**_write_values(form), "name": "my-project"}
            return _write_page(request, api, values, problem=EXPIRED_TEXT, status_code=410)
        if _read_code(workspace) is None:
            return _not_found(request)
        data, problem = _clean_code(code)
        status = 400
        if problem is None:
            try:
                _replace_code(request, session, api, workspace, data)
            except UploadRefused as exc:
                problem, status = clean_text(exc.reason, 400), exc.status
        if problem:
            return _report_page(
                request, workspace, api, status_code=status, code=code, code_error=problem
            )
        if form.get("then") == "submit":
            return submit(request, wid, _memories(request.app).get(wid, ""))
        return RedirectResponse(f"/projects/w/{wid}", status_code=303)

    return await run_in_threadpool(work)


# -- back from a job to its code -----------------------------------------------------------


def editable_manifest(package: dict | None) -> PackageManifest | None:
    """The manifest of a registered package that the code page can edit: a user package
    whose only file is a small `main.py`, which is also what it runs."""
    if not isinstance(package, dict) or package.get("kind") != "package":
        return None
    try:
        manifest = PackageManifest.model_validate(package.get("manifest"))
    except ValidationError:
        return None
    if manifest.entry is None or manifest.entry.script != CODE_FILE or len(manifest.files) != 1:
        return None
    only = manifest.files[0]
    return manifest if only.path == CODE_FILE and only.size <= CODE_MAX_BYTES else None


def open_workspace(request: Request) -> str | None:
    """The id of the project this session has open, if it still exists."""
    wid = current_session(request).workspace
    return wid if Workspace.open(_base(request), wid) else None


def _spec_of(manifest: PackageManifest) -> ProjectSpec:
    data = manifest.model_dump(mode="json")
    return ProjectSpec.model_validate(
        {
            "project": {
                "name": data["name"],
                "version": data["version"],
                "python": data["python"],
            },
            "entry": data["entry"],
            "environment": {
                "digest": data["environment"],
                "requirements": [f"{r['name']}=={r['version']}" for r in data["requirements"]],
            },
            "datasets": data["inputs"],
            "files": {"include": [CODE_FILE]},
            "limits": data["limits"],
            "config": data["config"],
        }
    )


@router.post("/jobs/{job_id}/edit")
def edit_job(request: Request, job_id: str) -> Response:
    """Open the code a job ran as a new project: everything its package recorded, plus
    the job's kind and memory. It works after the original project is gone."""
    session = current_session(request)
    api = api_for(request)
    try:
        uid = str(uuid.UUID(job_id))
    except ValueError:
        return _not_found(request)
    job = api.job(uid)  # another user's job is a 404 from the controller
    digest = job.get("package")
    if not isinstance(digest, str) or not _DIGEST.match(digest):
        return _no_code(request)
    manifest = editable_manifest(api.package(digest))
    if manifest is None:
        return _no_code(request)
    base = _base(request)
    base.mkdir(parents=True, exist_ok=True)
    limits = Limits.from_policy(api.policy())
    scratch = Workspace.create(base, limits)  # swept like any other if this dies
    try:
        only = manifest.files[0]
        target = scratch.root / "code.part"
        http = _Bearer(request.app.state.http, session.token)
        download_verified(http, f"/blobs/{only.sha256}", only.sha256, only.size, target)
        data = target.read_bytes()
        data.decode("utf-8")
        if b"\x00" in data:
            return _no_code(request)
        spec = _spec_of(manifest)
        kind = job.get("kind")
        spec.project.resource_class = WorkloadClass(kind)
        wid = _create_written(request, session, api, spec, data)
    except UploadRefused as exc:
        return _refusal(request, exc)
    except (ValueError, SpecError):  # not text, or not a spec this portal can write
        return _no_code(request)
    except (OSError, httpx.HTTPError):  # transfer and verification errors are OSErrors
        return error_page(
            request,
            status_code=502,
            title="Code not opened",
            message="UDCS couldn't fetch this job's code. Try again in a minute.",
        )
    finally:
        scratch.delete()
    memory = job.get("memory_mb")
    if isinstance(memory, int) and MIN_MEMORY <= memory <= MAX_MEMORY:
        _remember_memory(request.app, wid, memory)
    return RedirectResponse(f"/projects/w/{wid}", status_code=303)


def _no_code(request: Request) -> Response:
    return error_page(
        request,
        status_code=409,
        title="This code can't be edited here",
        message="Only a project with a single main.py can be edited in the browser. "
        "Open the project folder instead.",
    )


# -- dependencies --------------------------------------------------------------------------


def _approved(api: Api, digest: str, kind: str) -> PackageManifest | None:
    """The manifest of an approved environment or dataset, or None."""
    if not _DIGEST.match(digest):  # never put anything else into a controller URL
        return None
    row = api.package(digest)
    if row is None or row.get("kind") != kind or not row.get("approved"):
        return None
    return PackageManifest.model_validate(row["manifest"])


def _edited_spec(
    spec: ProjectSpec, form: dict[str, Any], python: str | None = None
) -> tuple[ProjectSpec | None, list[str]]:
    data = spec.model_dump(mode="json")
    if python:
        data["project"]["python"] = python
    digest = str(form.get("environment") or "").strip()
    lines = [ln.strip() for ln in str(form.get("requirements") or "").splitlines()]
    pins = [ln for ln in lines if ln]
    if len(pins) > _PIN_LINES_MAX:
        return None, [f"environment.requirements: at most {_PIN_LINES_MAX} lines"]
    data["environment"] = {"digest": digest or None, "requirements": pins}
    data["datasets"] = [{"name": name, "digest": d} for d, name in form["datasets"].items()]
    try:
        new = ProjectSpec.model_validate(data)
    except ValidationError as exc:
        return None, [
            f"{'.'.join(str(p) for p in e['loc']) or SPEC_FILENAME}: {e['msg']}"
            for e in exc.errors()
        ]
    return new, []


def _apply_dependencies(workspace: Workspace, form: dict[str, Any], api: Api) -> list[str]:
    """Rewrite udcs.toml with the edited dependencies; returns problems (nothing is
    changed if there are any). The candidate goes through `load_spec`, the CLI's own
    loader, before it replaces the file."""
    project = workspace.project_dir()
    try:
        spec = load_spec(project / SPEC_FILENAME)
    except SpecError as exc:
        return exc.problems
    python = None
    digest = str(form.get("environment") or "").strip()
    if digest != spec.environment.digest:  # as `udcs env use`: its Python comes with it
        environment = _approved(api, digest, "environment")
        python = environment.python if environment is not None else None
    new, problems = _edited_spec(spec, form, python)
    if new is None:
        return problems
    # The candidate is built outside the project folder, so no user file can be touched
    # or collide with it; only udcs.toml itself is replaced, atomically.
    scratch = workspace.root.parent / f"{workspace.wid}.edit"
    candidate = scratch / SPEC_FILENAME
    try:
        scratch.mkdir(exist_ok=True)
        write_spec(candidate, new)
        load_spec(candidate)
        candidate.replace(project / SPEC_FILENAME)
    except SpecError as exc:
        return exc.problems
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
    return []


@router.post("/projects/w/{wid}/dependencies")
async def dependencies(request: Request, wid: str) -> Response:
    session = current_session(request)
    api = api_for(request)
    workspace = _workspace_for(request, wid, session)
    if workspace is None:
        return _not_found(request)
    posted = await request.form(**FORM_LIMITS)
    chosen: dict[str, str] = {}
    for key in posted:
        match = re.fullmatch(r"ds_([0-9a-f]{64})", key)
        if match:
            digest = match.group(1)
            chosen[digest] = str(posted.get(f"dsname_{digest}") or "").strip()
    form = {
        "environment": posted.get("environment", ""),
        "requirements": posted.get("requirements", ""),
        "datasets": chosen,
    }

    def work() -> Response:
        problems = _apply_dependencies(workspace, form, api)
        if problems:
            return _report_page(
                request, workspace, api, status_code=400, edit_problems=problems, form=form
            )
        return RedirectResponse(f"/projects/w/{wid}", status_code=303)

    return await run_in_threadpool(work)


# -- register and submit -------------------------------------------------------------------


class RegisterFailed(Exception):
    """Uploading or registering failed; the message is safe to show."""


def _register_failed(request: Request, exc: RegisterFailed, *, title: str, tail: str) -> Response:
    return error_page(request, status_code=502, title=title, message=str(exc), detail=tail)


def _register(request: Request, session: Session, api: Api, report: Report) -> str:
    """Upload every file the manifest names, register it, and return the digest. The
    controller must report the digest the portal computed itself."""
    manifest = report.manifest
    assert manifest is not None
    http = _Bearer(request.app.state.http, session.token)
    uploader = ChunkedUploader(http, prefix="/blobs")
    try:
        held = owned_blobs(http, [(f.sha256, f.size) for f in manifest.files])
    except TransferError as exc:
        raise RegisterFailed(f"upload failed: {clean_text(exc, 200)}") from None
    except httpx.HTTPError:
        raise RegisterFailed("cannot reach the controller") from None
    for item in manifest.files:
        if item.sha256 in held:
            continue
        try:
            uploader.upload(report.paths[item.path], sha256=item.sha256, size=item.size)
        except TransferError as exc:
            raise RegisterFailed(
                f"{shown(item.path)}: upload failed: {clean_text(exc, 200)}"
            ) from None
        except httpx.HTTPError:
            raise RegisterFailed("cannot reach the controller") from None
        held.add(item.sha256)  # another path with the same content costs nothing
    registered = api.register(manifest)
    if registered.get("digest") != manifest.digest():
        raise RegisterFailed("The controller computed a different digest")
    return manifest.digest()


@router.post("/projects/w/{wid}/register")
def register(request: Request, wid: str) -> Response:
    session = current_session(request)
    api = api_for(request)
    workspace = _workspace_for(request, wid, session)
    if workspace is None:
        return _not_found(request)
    report = _check(workspace, api)
    if not report.ok:
        return _report_page(request, workspace, api, report=report, status_code=400)
    try:
        digest = _register(request, session, api, report)
    except RegisterFailed as exc:
        return _register_failed(request, exc, title="Not registered", tail="Nothing was submitted.")
    return _report_page(request, workspace, api, report=report, registered=digest)


@router.post("/projects/w/{wid}/submit")
def submit(request: Request, wid: str, memory_mb: Annotated[str, Form()] = "") -> Response:
    session = current_session(request)
    api = api_for(request)
    workspace = _workspace_for(request, wid, session)
    if workspace is None:
        return _not_found(request)
    report = _check(workspace, api)
    typed = memory_mb.strip()[:16] or None  # shown again on every page that refuses
    if not report.ok:
        return _report_page(
            request, workspace, api, report=report, status_code=400, memory_mb=typed
        )
    if not api.deployment().get("user_code_enabled"):
        report.user_code_enabled = False
        return _report_page(request, workspace, api, report=report, notice=H9_TEXT, memory_mb=typed)
    assert report.spec is not None
    memory, problem = _job_memory(report.spec), None
    if typed:
        memory, problem = _integer(memory_mb, MIN_MEMORY, MAX_MEMORY, "Memory", " MB")
    if problem:
        return _report_page(
            request,
            workspace,
            api,
            report=report,
            status_code=400,
            memory_mb=typed,
            memory_error=problem,
        )
    try:
        digest = _register(request, session, api, report)
        job = api.submit(
            {
                "name": report.spec.project.name,
                "kind": report.spec.project.resource_class.value,
                "total_units": 1,  # no meaning for user code yet (ADR 0002 open decision)
                "memory_mb": memory,
                "package": digest,
            }
        )
    except RegisterFailed as exc:
        return _register_failed(request, exc, title="Not submitted", tail="No job was created.")
    except ClientError as exc:
        if exc.code == Exit.DISABLED:
            return _report_page(
                request, workspace, api, report=report, notice=H9_TEXT, memory_mb=typed
            )
        raise
    _remember_memory(request.app, wid, memory)
    return RedirectResponse(f"/jobs/{job['id']}", status_code=303)


@router.post("/projects/w/{wid}/discard")
def discard(request: Request, wid: str) -> Response:
    session = current_session(request)
    workspace = _workspace_for(request, wid, session)
    if workspace is None:
        return _not_found(request)
    with _swap_lock:
        session.workspace = None
    _forget(request.app, wid)
    workspace.delete()
    return RedirectResponse("/projects/open", status_code=303)
