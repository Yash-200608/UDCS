"""The signed-in home page and its two live regions (the pool and your work)."""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends, Request
from starlette.responses import Response

from udcs_client.api import Api
from udcs_client.output import ClientError
from udcs_portal.viewmodels.home import build_home, work_cards
from udcs_web_common.controller import api_for
from udcs_web_common.pages import render
from udcs_web_common.polling import next_delay
from udcs_web_common.sessions import current_session

router = APIRouter()

HOME_JOBS = 5
LOG_LINES = 200
POOL_POLL_SECONDS = 30
WORK_KEY = "home-work"
NO_STORE = {"Cache-Control": "no-store"}


def _tolerant(call: Any, *args: Any, **kwargs: Any) -> Any:
    """The call's result, or None when it fails. A 401 still ends the session."""
    try:
        return call(*args, **kwargs)
    except ClientError as exc:
        if exc.status == 401:
            raise
        return None


RUNNING_JOBS = 50  # enough to know whether any of the viewer's work is live


def _jobs(api: Api) -> list[dict] | None:
    jobs = _tolerant(api.jobs, limit=HOME_JOBS)
    return jobs if isinstance(jobs, list) else None


def _logs(api: Api, jobs: list[dict] | None) -> dict[str, list[dict] | None]:
    logs: dict[str, list[dict] | None] = {}
    for job in jobs or ():
        if isinstance(job, dict) and job.get("id"):
            logs[str(job["id"])] = _tolerant(api.logs, str(job["id"]), limit=LOG_LINES)
    return logs


def _context(request: Request, api: Api, *, with_logs: bool) -> dict[str, Any]:
    summary = _tolerant(api.resources_summary)
    jobs = _jobs(api)
    running = _tolerant(api.jobs, state="running", limit=RUNNING_JOBS)
    logs = _logs(api, jobs) if with_logs else {}
    now = request.app.state.clock()
    username = current_session(request).user.get("username")
    viewer = username if isinstance(username, str) else None
    home = build_home(summary, jobs or [], logs, now=now, running_jobs=running, viewer=viewer)
    return {
        "home": home,
        "cards": work_cards(jobs or [], logs, now=now, viewer=viewer),
        "jobs_failed": jobs is None,
        "pool_delay": POOL_POLL_SECONDS,
    }


def _work_delay(request: Request, context: dict[str, Any]) -> float:
    session = current_session(request)
    fingerprint = "|".join(
        [str(context["jobs_failed"]), *(c.row.id + c.journey.fingerprint for c in context["cards"])]
    )
    return next_delay(session.poll, WORK_KEY, fingerprint)


@router.get("/")
def home(request: Request, api: Annotated[Api, Depends(api_for)]) -> Response:
    # Ask the controller on every page load: a session revoked elsewhere (a user
    # deactivated by an admin) then ends here at once, not at the BFF's idle timeout.
    api.me()
    context = _context(request, api, with_logs=True)
    context["work_delay"] = _work_delay(request, context)
    return render(request, "pages/home.html", context)


@router.get("/partials/pool")
def pool_partial(request: Request, api: Annotated[Api, Depends(api_for)]) -> Response:
    context = _context(request, api, with_logs=False)
    return render(request, "partials/pool.html", context, headers=NO_STORE)


@router.get("/partials/work")
def work_partial(request: Request, api: Annotated[Api, Depends(api_for)]) -> Response:
    context = _context(request, api, with_logs=True)
    context["work_delay"] = _work_delay(request, context)
    return render(request, "partials/work.html", context, headers=NO_STORE)
