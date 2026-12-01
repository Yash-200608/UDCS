"""User-facing job-group endpoints (ADR 0005, M6a task arrays).

A group is a parent record; its tasks are ordinary jobs, so a single task is also
reachable through /jobs/{id} (logs, result, cancel). Access follows jobs exactly: the
owner or a manage_jobs user; anyone else gets 404, never 403.
"""

from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, HTTPException, Query, Request, Response, status
from sqlalchemy import select

from udcs_controller.audit.models import ActorType
from udcs_controller.audit.service import record_event
from udcs_controller.auth.deps import AuthContext
from udcs_controller.core.cursor import (
    decode_cursor,
    encode_cursor,
    keyset_before,
    set_next_page,
)
from udcs_controller.core.request_context import Now
from udcs_controller.database.session import DbSession
from udcs_controller.jobs import service
from udcs_controller.jobs.models import Job, JobGroup
from udcs_controller.jobs.router import (
    SubmitJobs,
    _manager,
    _package_for,
    _reap,
    _run_limits,
    to_out,
)
from udcs_controller.jobs.schemas import JobGroupCreate, JobGroupOut, JobOut
from udcs_shared.jobs import GroupMode, GroupState, JobSpec

router = APIRouter(prefix="/job-groups", tags=["job-groups"])


def _visible_group(db: DbSession, auth: AuthContext, group_id: uuid.UUID) -> JobGroup:
    group = db.get(JobGroup, group_id)
    # Someone else's group is reported as missing, not forbidden: no existence oracle.
    if group is None or (group.owner_id != auth.user.id and not _manager(auth)):
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail="job group not found")
    return group


def _outs(db: DbSession, groups: list[JobGroup]) -> list[JobGroupOut]:
    ids = [g.id for g in groups]
    counts = service.group_counts(db, ids)
    failed = service.group_failed_indices(db, ids)
    return [
        JobGroupOut(
            id=g.id,
            name=g.name,
            owner_id=g.owner_id,
            mode=g.mode,
            state=g.state,
            task_count=g.task_count,
            max_failures=g.max_failures,
            priority=g.priority,
            template=g.template,
            counts=counts[g.id],
            progress=min(1.0, counts[g.id]["succeeded"] / g.task_count),
            failed_tasks=failed[g.id],
            created_at=g.created_at,
            updated_at=g.updated_at,
            finished_at=g.finished_at,
        )
        for g in groups
    ]


@router.post("", response_model=JobGroupOut, status_code=status.HTTP_201_CREATED)
def submit(
    body: JobGroupCreate, auth: SubmitJobs, request: Request, db: DbSession, now: Now
) -> JobGroupOut:
    if body.mode != GroupMode.ARRAY:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"mode {body.mode.value!r} is not available yet; use 'array'",
        )
    template = body.template
    # Exactly the checks POST /jobs makes, on the same template fields.
    if template.priority > 0 and not _manager(auth):
        raise HTTPException(status.HTTP_403_FORBIDDEN, detail="priority requires manage_jobs")
    digest = _package_for(template, auth, request, db)
    try:
        group = service.submit_group(
            db,
            owner=auth.user,
            name=body.name,
            tasks=body.tasks,
            spec=JobSpec(
                kind=template.kind,
                total_units=1 if digest else template.total_units,  # packages have no units
                memory_mb=template.memory_mb,
                package=digest,
            ),
            priority=template.priority,
            max_failures=body.max_failures,
            template=template.model_dump(mode="json"),
            package_digest=digest,
            run_limits=_run_limits(request, db, digest) if digest else None,
            now=now,
            settings=request.app.state.settings,
        )
    except service.JobRejected as exc:
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, detail=str(exc)) from None
    record_event(
        db,
        request,
        now=now,
        actor_type=ActorType.USER,
        actor_id=auth.user.id,
        action="job_group.submitted",
        target_type="job_group",
        target_id=str(group.id),
        details={"mode": group.mode.value, "tasks": group.task_count, "kind": template.kind.value},
    )
    db.commit()
    return _outs(db, [group])[0]


@router.get("", response_model=list[JobGroupOut])
def list_groups(
    auth: SubmitJobs,
    request: Request,
    response: Response,
    db: DbSession,
    state: GroupState | None = None,
    all_users: Annotated[bool, Query(alias="all")] = False,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    before: Annotated[
        str | None, Query(description="opaque cursor from X-Next-Cursor: only older groups")
    ] = None,
) -> list[JobGroupOut]:
    cursor = None
    if before is not None:
        try:
            cursor = decode_cursor(before)
        except ValueError:
            raise HTTPException(
                status.HTTP_422_UNPROCESSABLE_CONTENT, detail="invalid cursor"
            ) from None
    # One extra row tells us whether another page exists without a second query.
    query = select(JobGroup).order_by(JobGroup.created_at.desc(), JobGroup.id.desc())
    query = query.limit(limit + 1)
    if not (all_users and _manager(auth)):
        query = query.where(JobGroup.owner_id == auth.user.id)
    if state is not None:
        query = query.where(JobGroup.state == state)
    if cursor is not None:
        query = query.where(keyset_before(JobGroup.created_at, JobGroup.id, cursor))
    rows = list(db.scalars(query))
    if len(rows) > limit:
        rows = rows[:limit]
        set_next_page(request, response, encode_cursor(rows[-1].created_at, rows[-1].id))
    return _outs(db, rows)


@router.get("/{group_id}", response_model=JobGroupOut)
def get_group(
    group_id: uuid.UUID, auth: SubmitJobs, request: Request, db: DbSession, now: Now
) -> JobGroupOut:
    _reap(request, db, now)  # a silent node's tasks must show as requeued, as for /jobs
    db.commit()
    return _outs(db, [_visible_group(db, auth, group_id)])[0]


@router.get("/{group_id}/tasks", response_model=list[JobOut])
def list_tasks(
    group_id: uuid.UUID,
    auth: SubmitJobs,
    request: Request,
    db: DbSession,
    now: Now,
    limit: Annotated[int, Query(ge=1, le=1000)] = 1000,
    after: Annotated[int | None, Query(ge=0, description="only tasks with a larger index")] = None,
) -> list[JobOut]:
    group = _visible_group(db, auth, group_id)
    _reap(request, db, now)
    db.commit()
    query = select(Job).where(Job.group_id == group.id)
    if after is not None:
        query = query.where(Job.task_index > after)
    rows = db.scalars(query.order_by(Job.task_index.asc()).limit(limit))
    return [to_out(job, show_node=_manager(auth)) for job in rows]


@router.post("/{group_id}/cancel", response_model=JobGroupOut)
def cancel(
    group_id: uuid.UUID, auth: SubmitJobs, request: Request, db: DbSession, now: Now
) -> JobGroupOut:
    group = _visible_group(db, auth, group_id)
    try:
        service.cancel_group(db, group, now=now, reason=f"by {auth.user.username}")
    except service.InvalidJobTransition as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, detail=str(exc)) from None
    record_event(
        db,
        request,
        now=now,
        actor_type=ActorType.USER,
        actor_id=auth.user.id,
        action="job_group.cancelled",
        target_type="job_group",
        target_id=str(group.id),
    )
    db.commit()
    return _outs(db, [group])[0]
