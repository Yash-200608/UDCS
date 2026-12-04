"""Job lifecycle and the pull-based scheduler. Callers commit.

State machine (controller view):
    queued -> assigned -> running -> succeeded | failed
       ^          |           |
       +----------+-----------+   requeue: lease lost, agent lost the job,
                                  node left ACTIVE, or a retryable failure
    any non-terminal -> cancelled (user or admin)

Invariants:
- `attempt` (the fencing token) increases on every assignment. A report for any
  other attempt, or from a node the job is not assigned to, changes nothing and
  the node is told to cancel it.
- Every scheduling fact is in the database. A controller restart loses nothing,
  and leases are not reaped until one lease period after start, so nodes that kept
  working through a controller outage can renew first.
- The node decides how much new work it will take (`NodeJobCapacity`, derived from
  its local protection envelope). The scheduler only chooses *which* jobs fit that offer.

Concurrency (PostgreSQL; SQLite serializes writers and ignores row locks):
- Lock order: a group's row before any of its tasks' rows, several groups in ascending
  id order (see gangs.py for the full rule, which also covers gang offers). Paths that
  find group work while already holding job locks take the group with SKIP LOCKED.
- Every read-modify-write of a job row locks it (`FOR UPDATE`), so a node's report,
  another node's lease reaper and a user's cancel cannot overwrite each other.
- The reaper and candidate selection use `SKIP LOCKED`: they never wait on a row
  another sync holds. Claimers therefore cannot deadlock, and two nodes never pick
  the same candidate.
- The claim UPDATE keeps `WHERE state = 'queued'` as a second, independent guard.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import heapq
import logging
import uuid
from collections import Counter
from datetime import datetime, timedelta

from sqlalchemy import and_, case, func, or_, select, true, update
from sqlalchemy.orm import Session

from udcs_controller.auth.models import User
from udcs_controller.config import Settings
from udcs_controller.jobs.models import Job, JobCheckpoint, JobGroup, JobLog
from udcs_controller.nodes.models import Node
from udcs_controller.nodes.service import check_protocol
from udcs_shared.agent_api import NodeAdminState
from udcs_shared.jobs import (
    MAX_ASSIGNMENTS_PER_SYNC,
    MAX_CHECKPOINT_BYTES,
    TERMINAL_GROUP_STATES,
    TERMINAL_JOB_STATES,
    AgentJobReport,
    CheckpointRef,
    CheckpointUpload,
    FailureKind,
    GroupMode,
    GroupState,
    JobAssignment,
    JobResult,
    JobSpec,
    JobState,
    JobSyncRequest,
    JobSyncResponse,
    LocalJobState,
    NodeJobCapacity,
    PackageRunLimits,
    expected_checksum,
    validate_catalog_checkpoint,
)
from udcs_shared.packages import OutputManifest, PackageManifest
from udcs_shared.protection import WorkloadClass

logger = logging.getLogger(__name__)

ACTIVE_JOB_STATES = (JobState.ASSIGNED, JobState.RUNNING)
# Candidate selection (see _assign): the owners looked at per sync, and how many queued
# jobs each of them contributes. At most 32 x 16 rows are read and locked per sync.
_OWNER_WINDOW = 32
_PER_OWNER_CANDIDATES = 16


class JobRejected(Exception):
    pass


class InvalidJobTransition(Exception):
    pass


# -- logs ----------------------------------------------------------------------------------


def add_log(db: Session, job: Job, message: str, *, at: datetime, source: str = "controller"):
    db.add(JobLog(job_id=job.id, at=at, attempt=job.attempt, source=source, message=message[:200]))


def _log_count(db: Session, job: Job) -> int:
    return db.scalar(select(func.count()).select_from(JobLog).where(JobLog.job_id == job.id)) or 0


# -- user operations -----------------------------------------------------------------------


def _new_job(
    *,
    owner: User,
    spec: JobSpec,
    name: str,
    priority: int,
    now: datetime,
    package_digest: str | None,
    run_limits: PackageRunLimits | None,
    group_id: uuid.UUID | None = None,
    task_index: int | None = None,
    gang: bool = False,
) -> Job:
    return Job(
        id=uuid.uuid4(),
        owner_id=owner.id,
        package_digest=package_digest,
        run_limits=run_limits.model_dump(mode="json") if run_limits is not None else None,
        name=name,
        kind=spec.kind,
        total_units=spec.total_units,
        memory_mb=spec.memory_mb,
        priority=priority,
        state=JobState.QUEUED,
        created_at=now,
        updated_at=now,
        queued_at=now,
        attempt=0,
        failures=0,
        requeues=0,
        units_done=0,
        cpu_seconds=0.0,
        memory_bytes=0,
        group_id=group_id,
        task_index=task_index,
        gang=gang,
        delivered=True,
    )


def _submitted_message(spec: JobSpec, package_digest: str | None) -> str:
    if package_digest:
        return f"submitted: package {package_digest[:12]} ({spec.kind.value})"
    return f"submitted: {spec.kind.value} x {spec.total_units} units"


def submit_job(
    db: Session,
    *,
    owner: User,
    spec: JobSpec,
    name: str,
    priority: int,
    now: datetime,
    settings: Settings,
    package_digest: str | None = None,
    run_limits: PackageRunLimits | None = None,
) -> Job:
    # Array tasks have their own allowance (max_queued_tasks_per_user); a big array must
    # not stop its owner from submitting an ordinary job.
    active = db.scalar(
        select(func.count())
        .select_from(Job)
        .where(
            Job.owner_id == owner.id,
            Job.group_id.is_(None),
            Job.state.not_in(list(TERMINAL_JOB_STATES)),
        )
    )
    if (active or 0) >= settings.max_active_jobs_per_user:
        raise JobRejected(f"at most {settings.max_active_jobs_per_user} unfinished jobs per user")
    job = _new_job(
        owner=owner,
        spec=spec,
        name=name,
        priority=priority,
        now=now,
        package_digest=package_digest,
        run_limits=run_limits,
    )
    db.add(job)
    db.flush()
    add_log(db, job, _submitted_message(spec, package_digest), at=now)
    return job


def submit_group(
    db: Session,
    *,
    owner: User,
    name: str,
    tasks: int,
    spec: JobSpec,
    priority: int,
    max_failures: int | None,
    template: dict,
    now: datetime,
    settings: Settings,
    package_digest: str | None = None,
    run_limits: PackageRunLimits | None = None,
    mode: GroupMode = GroupMode.ARRAY,
) -> JobGroup:
    """Create a group and all its tasks in the caller's transaction (all or nothing).
    A gang's tasks are its ranks; they count against the same queued-task allowance."""
    queued = db.scalar(
        select(func.count())
        .select_from(Job)
        .where(
            Job.owner_id == owner.id,
            Job.group_id.is_not(None),
            Job.state == JobState.QUEUED,
        )
    )
    limit = settings.max_queued_tasks_per_user
    if (queued or 0) + tasks > limit:
        raise JobRejected(
            f"at most {limit} queued tasks per user ({queued or 0} queued now, "
            f"this {mode.value} adds {tasks})"
        )
    if mode == GroupMode.GANG:
        queued_gangs = db.scalar(
            select(func.count())
            .select_from(JobGroup)
            .where(
                JobGroup.owner_id == owner.id,
                JobGroup.mode == GroupMode.GANG,
                JobGroup.state == GroupState.QUEUED,
            )
        )
        if (queued_gangs or 0) >= settings.max_queued_gangs_per_user:
            raise JobRejected(
                f"at most {settings.max_queued_gangs_per_user} queued gangs per user "
                f"({queued_gangs or 0} queued now)"
            )
    group = JobGroup(
        id=uuid.uuid4(),
        owner_id=owner.id,
        name=name,
        mode=mode,
        task_count=tasks,
        max_failures=max_failures,
        state=GroupState.QUEUED,
        template=template,
        priority=priority,
        created_at=now,
        updated_at=now,
        gang_attempt=0,
        gang_requeues=0,
    )
    db.add(group)
    db.flush()  # the tasks reference it
    message = _submitted_message(spec, package_digest)
    members = [
        _new_job(
            owner=owner,
            spec=spec,
            name=f"{name}[{index}]",
            priority=priority,
            now=now,
            package_digest=package_digest,
            run_limits=run_limits,
            group_id=group.id,
            task_index=index,
            gang=mode == GroupMode.GANG,
        )
        for index in range(tasks)
    ]
    db.add_all(members)
    db.flush()
    db.add_all(
        [
            JobLog(
                job_id=job.id,
                at=now,
                attempt=0,
                source="controller",
                message=f"{message} ({'rank' if mode == GroupMode.GANG else 'task'} "
                f"{job.task_index} of {tasks})"[:200],
            )
            for job in members
        ]
    )
    return group


def lock_job(db: Session, job: Job) -> None:
    """Lock a job for a read-modify-write, honouring the lock order: its group first
    (`group_id` never changes, so reading it unlocked is safe), then the job, reloaded."""
    if job.group_id is not None:
        from udcs_controller.jobs.gangs import lock_group

        lock_group(db, job.group_id, wait=True)
    db.refresh(job, with_for_update=True)


def cancel_job(db: Session, job: Job, *, now: datetime, reason: str) -> None:
    """The caller holds the locks (lock_job). Cancelling one rank of a gang cancels the
    whole gang: a gang never runs with a rank missing."""
    if job.state in TERMINAL_JOB_STATES:
        raise InvalidJobTransition(f"job is already {job.state.value}")
    if job.gang:
        group = db.get(JobGroup, job.group_id)
        cancel_group(db, group, now=now, reason=f"rank {job.task_index} cancelled {reason}")
        return
    # The node (if any) learns on its next sync: its report no longer matches a live
    # assignment, so it is told to cancel and discard the workload.
    _finish(db, job, JobState.CANCELLED, now=now)
    add_log(db, job, f"cancelled: {reason}", at=now)


def spec_of(job: Job, *, task_count: int | None = None) -> JobSpec:
    return JobSpec(
        kind=job.kind,
        total_units=job.total_units,
        memory_mb=job.memory_mb,
        package=job.package_digest,
        limits=PackageRunLimits.model_validate(job.run_limits) if job.run_limits else None,
        task_index=job.task_index,
        task_count=task_count if job.task_index is not None else None,
    )


# -- transitions ---------------------------------------------------------------------------


def _drop_checkpoint(db: Session, job: Job) -> None:
    checkpoint = db.get(JobCheckpoint, job.id)
    if checkpoint is not None:
        db.delete(checkpoint)
        db.flush()  # later lookups in this transaction must not see it


def _finish(
    db: Session,
    job: Job,
    state: JobState,
    *,
    now: datetime,
    error: str | None = None,
    update_group: bool = True,
) -> None:
    _drop_checkpoint(db, job)  # a finished job never resumes; free the storage
    job.state = state
    job.finished_at = now
    job.updated_at = now
    job.lease_expires_at = None
    if error is not None:
        job.error = error[:300]
    if update_group and job.group_id is not None:
        refresh_group(db, job.group_id, now=now)


def _requeue(db: Session, job: Job, *, now: datetime, reason: str, settings: Settings) -> None:
    """Back to the queue, keeping its original queue position. Progress is kept if a
    checkpoint reached the controller; only work after the last upload is repeated.
    A gang rank takes its whole gang with it (the caller holds the group lock)."""
    if job.gang:
        from udcs_controller.jobs.gangs import requeue_gang

        requeue_gang(db, job, now=now, reason=reason, settings=settings)
        return
    job.requeues += 1
    if job.requeues > settings.job_max_requeues:
        _finish(db, job, JobState.FAILED, now=now, error=f"requeued too often (last: {reason})")
        add_log(db, job, f"failed: requeued too often ({reason})", at=now)
        return
    job.state = JobState.QUEUED
    job.node_id = None
    job.lease_expires_at = None
    job.assigned_at = None
    checkpoint = db.get(JobCheckpoint, job.id)
    job.units_done = checkpoint.units_done if checkpoint is not None else 0
    job.local_state = None
    job.last_report_at = None  # the next attempt has not reported yet
    job.cpu_seconds = 0.0
    job.memory_bytes = 0
    # Outputs and exit code belong to the attempt that produced them: a later attempt
    # must never appear to have produced an earlier one's outputs.
    job.output_manifest = None
    job.exit_code = None
    job.updated_at = now
    resume = f"; resumes from checkpoint at {checkpoint.units_done} units" if checkpoint else ""
    add_log(db, job, f"requeued: {reason}{resume}", at=now)


def _record_failure(
    db: Session, job: Job, *, now: datetime, error: str, settings: Settings
) -> None:
    job.failures += 1
    job.error = error[:300]
    if job.gang:
        # Any failure of a rank stops its gang; the gang-level cap applies, not this one.
        add_log(db, job, f"attempt {job.attempt} failed: {error}", at=now)
        _drop_checkpoint(db, job)
        _requeue(db, job, now=now, reason=f"failed: {error}", settings=settings)
        return
    if job.failures >= settings.job_max_failures:
        _finish(db, job, JobState.FAILED, now=now)
        add_log(db, job, f"failed: {error}", at=now)
        return
    add_log(db, job, f"attempt {job.attempt} failed: {error}", at=now)
    _drop_checkpoint(db, job)  # the failed run's state may be the cause: retry clean
    job.requeues -= 1  # a retry after a failure is counted as a failure, not a requeue
    _requeue(db, job, now=now, reason="retry after failure", settings=settings)


def verify_result(job: Job, result: JobResult | None) -> str | None:
    """None if the result is acceptable, otherwise why not."""
    if result is None:
        return "completed without a result"
    if result.units != job.total_units:
        return f"result covers {result.units} of {job.total_units} units"
    if int(result.checksum) != expected_checksum(job.total_units):
        return "result checksum does not match (lost or repeated units)"
    return None


def reap_expired_leases(
    db: Session, *, now: datetime, settings: Settings, controller_started_at: datetime
) -> int:
    if now - controller_started_at < settings.job_lease:
        return 0  # just restarted: give nodes one lease period to renew first
    from udcs_controller.jobs import gangs

    expired = db.scalars(
        select(Job)
        .where(
            Job.state.in_(ACTIVE_JOB_STATES),
            Job.lease_expires_at < now,
            Job.gang.is_(False),  # gang ranks: below, group first (lock order)
        )
        .with_for_update(skip_locked=True)  # a row being renewed right now is not expired
    ).all()
    for job in expired:
        if job.state not in ACTIVE_JOB_STATES:
            continue  # cancelled meanwhile by a group sweep triggered earlier in this loop
        if job.group_id is not None and job.requeues + 1 > settings.job_max_requeues:
            # This requeue fails the task, which recomputes its group: take the group
            # without waiting (we hold job locks), or leave the task for the next pass.
            from udcs_controller.jobs.gangs import lock_group

            if lock_group(db, job.group_id, wait=False) is None:
                continue
        _requeue(db, job, now=now, reason="lease expired (node unreachable)", settings=settings)
    if expired:
        logger.info("requeued jobs with expired leases", extra={"count": len(expired)})
    return len(expired) + gangs.reap_expired(db, now=now, settings=settings)


def reap(db: Session, *, now: datetime, settings: Settings, controller_started_at: datetime):
    """Everything time-driven: gangs not delivered in time, and expired leases."""
    from udcs_controller.jobs import gangs

    gangs.release_stale(db, now=now, settings=settings)
    reap_expired_leases(db, now=now, settings=settings, controller_started_at=controller_started_at)
    repair_groups(db, now=now)


def repair_groups(db: Session, *, now: datetime, limit: int = 50) -> None:
    """Close unfinished groups none of whose tasks is unfinished any more. Normally the
    last task's transition closes its group; this catches a recompute that was deferred
    because the group was busy (refresh_group never waits)."""
    open_tasks = (
        select(Job.id).where(Job.group_id == JobGroup.id, Job.state.in_(_UNFINISHED)).exists()
    )
    stuck = db.scalars(
        select(JobGroup.id)
        .where(JobGroup.state.in_([GroupState.QUEUED, GroupState.RUNNING]), ~open_tasks)
        .limit(limit)
    ).all()
    for group_id in stuck:
        refresh_group(db, group_id, now=now)


# -- task groups (ADR 0005) --------------------------------------------------------------

_UNFINISHED = (JobState.QUEUED, JobState.ASSIGNED, JobState.RUNNING)


def group_counts(db: Session, group_ids: list[uuid.UUID]) -> dict[uuid.UUID, dict[str, int]]:
    """Tasks per state for each group; every state is present, zero if none."""
    result = {gid: {state.value: 0 for state in JobState} for gid in group_ids}
    if not group_ids:
        return result
    rows = db.execute(
        select(Job.group_id, Job.state, func.count())
        .where(Job.group_id.in_(group_ids))
        .group_by(Job.group_id, Job.state)
    ).all()
    for group_id, state, count in rows:
        result[group_id][state.value] = count
    return result


def group_failed_indices(db: Session, group_ids: list[uuid.UUID]) -> dict[uuid.UUID, list[int]]:
    result: dict[uuid.UUID, list[int]] = {gid: [] for gid in group_ids}
    if not group_ids:
        return result
    rows = db.execute(
        select(Job.group_id, Job.task_index)
        .where(Job.group_id.in_(group_ids), Job.state == JobState.FAILED)
        .order_by(Job.group_id, Job.task_index)
    ).all()
    for group_id, index in rows:
        result[group_id].append(index)
    return result


def _close_group(group: JobGroup, state: GroupState, *, now: datetime) -> None:
    group.state = state
    group.finished_at = now
    group.updated_at = now


def refresh_group(db: Session, group_id: uuid.UUID, *, now: datetime) -> None:
    """Recompute a group's state from its tasks. The caller holds the group lock (taken
    before the triggering task's row: lock order), so taking it here again is a no-op.

    - running as soon as any task has been assigned (and stays so until it ends);
    - succeeded: every task succeeded;
    - failed: every task is finished and at least one failed, or more tasks failed than
      `max_failures` allows (the unfinished ones are then cancelled at once);
    - cancelled: every task is finished, none failed, and some were cancelled.
    Gangs: any failed rank fails the group at once (the other ranks are cancelled); the
    group is running while a formation stands and queued while it waits for one.
    A finished group never changes again."""
    # SKIP LOCKED: a lock this transaction already holds is returned; one held by
    # another transaction is never waited for while job rows are locked (lock order).
    # Every caller pre-locks the group, so a skip means a path that did not: the state
    # is then corrected by the next recompute or by repair_groups.
    group = db.scalars(
        select(JobGroup)
        .where(JobGroup.id == group_id)
        .with_for_update(skip_locked=True)
        .execution_options(populate_existing=True)
    ).first()
    if group is None:
        if db.get(JobGroup, group_id) is not None:
            logger.warning("group recompute deferred: group busy", extra={"group": str(group_id)})
        return
    if group.state in TERMINAL_GROUP_STATES:
        return
    db.flush()  # the counts must see the change that triggered this
    counts = group_counts(db, [group.id])[group.id]
    failed = counts[JobState.FAILED.value]
    unfinished = sum(counts[s.value] for s in _UNFINISHED)

    if group.mode == GroupMode.GANG:
        _refresh_gang(db, group, counts, now=now)
        return
    if group.max_failures is not None and failed > group.max_failures:
        if unfinished:
            _cancel_unfinished(
                db, group, now=now, reason=f"group exceeded max_failures={group.max_failures}"
            )
        _close_group(group, GroupState.FAILED, now=now)
        return
    if unfinished == 0:
        if failed:
            _close_group(group, GroupState.FAILED, now=now)
        elif counts[JobState.CANCELLED.value]:
            _close_group(group, GroupState.CANCELLED, now=now)
        else:
            _close_group(group, GroupState.SUCCEEDED, now=now)
        return
    started = counts[JobState.ASSIGNED.value] + counts[JobState.RUNNING.value] > 0 or any(
        counts[s.value] for s in TERMINAL_JOB_STATES
    )
    new_state = GroupState.RUNNING if started else GroupState.QUEUED
    if new_state != group.state:
        group.state = new_state
        group.updated_at = now


def _refresh_gang(db: Session, group: JobGroup, counts: dict[str, int], *, now: datetime) -> None:
    from udcs_controller.jobs.gangs import _clear_offers

    failed = counts[JobState.FAILED.value]
    unfinished = sum(counts[s.value] for s in _UNFINISHED)
    if failed:
        if unfinished:
            _cancel_unfinished(db, group, now=now, reason="another rank of the gang failed")
        _clear_offers(db, group.id)
        _close_group(group, GroupState.FAILED, now=now)
        return
    if unfinished == 0:
        cancelled = counts[JobState.CANCELLED.value]
        _close_group(group, GroupState.CANCELLED if cancelled else GroupState.SUCCEEDED, now=now)
        return
    new_state = GroupState.RUNNING if group.rendezvous else GroupState.QUEUED
    if new_state != group.state:
        group.state = new_state
        group.updated_at = now


def _mark_group_running(db: Session, group_id: uuid.UUID, *, now: datetime) -> None:
    """queued -> running after a task was claimed. SKIP LOCKED, never a wait: the caller
    holds locked candidate rows, and the lock order is group before job, so whoever holds
    this group (a group cancel, say) may be waiting for one of those rows. If the group is
    busy the transition is left to its next recompute; the API shows `running` as soon as
    any task has started either way (group_display_state)."""
    group = db.scalars(
        select(JobGroup)
        .where(JobGroup.id == group_id, JobGroup.state == GroupState.QUEUED)
        .with_for_update(skip_locked=True)
        .execution_options(populate_existing=True)
    ).first()
    if group is not None:
        group.state = GroupState.RUNNING
        group.updated_at = now


def group_display_state(group: JobGroup, counts: dict[str, int]) -> GroupState:
    """The stored state, except that an array stored as queued whose tasks have started
    is shown as running (see _mark_group_running for why the stored value can lag)."""
    if (
        group.mode == GroupMode.ARRAY
        and group.state == GroupState.QUEUED
        and any(
            counts[s.value] for s in (JobState.ASSIGNED, JobState.RUNNING, *TERMINAL_JOB_STATES)
        )
    ):
        return GroupState.RUNNING
    return group.state


def _cancel_unfinished(db: Session, group: JobGroup, *, now: datetime, reason: str) -> int:
    """Cancel every unfinished task. The tasks' nodes learn on their next sync."""
    tasks = db.scalars(
        select(Job)
        .where(Job.group_id == group.id, Job.state.in_(_UNFINISHED))
        .order_by(Job.task_index)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).all()
    for task in tasks:
        _finish(db, task, JobState.CANCELLED, now=now, update_group=False)
        add_log(db, task, f"cancelled: {reason}", at=now)
    return len(tasks)


def cancel_group(db: Session, group: JobGroup, *, now: datetime, reason: str) -> None:
    # The group row first, then its task rows: the lock order (gangs.py).
    db.refresh(group, with_for_update=True)
    if group.state in TERMINAL_GROUP_STATES:
        raise InvalidJobTransition(f"group is already {group.state.value}")
    _cancel_unfinished(db, group, now=now, reason=reason)
    if group.mode == GroupMode.GANG:
        from udcs_controller.jobs.gangs import _clear_offers

        _clear_offers(db, group.id)
    _close_group(group, GroupState.CANCELLED, now=now)


# -- the agent sync ------------------------------------------------------------------------


def _apply_report(
    db: Session,
    job: Job,
    report: AgentJobReport,
    *,
    now: datetime,
    settings: Settings,
    log_room: int,
) -> bool:
    """Apply a report from the job's current assignment. Returns True when it is terminal."""
    for line in report.logs[: max(0, log_room)]:
        add_log(
            db,
            job,
            line.message,
            at=now - timedelta(seconds=line.age_seconds),
            source="agent",
        )
    # Monotonic: a resumed attempt reports 0 until its workload has started.
    job.units_done = max(job.units_done, min(report.units_done, job.total_units))
    # The process is gone by the time it reports completion (0 s): keep the highest
    # value seen for this attempt. Reset on requeue.
    job.cpu_seconds = max(job.cpu_seconds, report.cpu_seconds)
    job.memory_bytes = report.memory_bytes
    job.local_state = report.state.value
    job.updated_at = now
    job.last_report_at = now  # only reached for the current node and attempt (fencing)
    job.lease_expires_at = now + settings.job_lease

    if job.package_digest is not None:
        return _apply_package_report(db, job, report, now=now, settings=settings)
    if report.state == LocalJobState.COMPLETED:
        problem = verify_result(job, report.result)
        if problem is None:
            job.result = report.result.model_dump(mode="json") if report.result else None
            job.units_done = job.total_units
            _finish(db, job, JobState.SUCCEEDED, now=now)
            add_log(db, job, "succeeded: result verified", at=now)
        else:
            _record_failure(db, job, now=now, error=problem, settings=settings)
        return True
    if report.state == LocalJobState.FAILED:
        _record_failure(
            db, job, now=now, error=report.error or "workload failed on the node", settings=settings
        )
        return True
    if job.state == JobState.ASSIGNED and report.state != LocalJobState.WAITING:
        job.state = JobState.RUNNING
        job.started_at = job.started_at or now
        add_log(db, job, "running on node", at=now)
    return False


_STARTED = (
    LocalJobState.RUNNING,
    LocalJobState.THROTTLED,
    LocalJobState.PAUSED,
    LocalJobState.CHECKPOINTING,
    LocalJobState.EVICTED,
    LocalJobState.UPLOADING,
)


def verify_package_result(job: Job, report: AgentJobReport) -> str | None:
    """None if a COMPLETED package report is acceptable. The outputs it names must be
    exactly the manifest this attempt reported (and whose blobs this attempt uploaded,
    checked by record_outputs), so no report can claim another attempt's outputs."""
    result = report.package_result
    if result is None:
        return "completed without a package result"
    if result.exit_code is None:
        return "completed without an exit code"
    manifest = job.output_manifest
    current = manifest if manifest and manifest.get("attempt") == report.attempt else None
    if current is None:
        if result.outputs_sha256 is not None or result.files:
            return "the outputs it names were never reported by this attempt"
        return None  # a run that wrote nothing
    if OutputManifest.model_validate(current).digest() != result.outputs_sha256:
        return "the result names different outputs than this attempt reported"
    return None


def _apply_package_report(
    db: Session, job: Job, report: AgentJobReport, *, now: datetime, settings: Settings
) -> bool:
    """Package jobs: no units, no checksum. Success means exit code 0 and verified
    outputs. A workload failure (non-zero exit, a limit) is final: re-running the same
    package elsewhere would fail the same way. Infrastructure failures are retried."""
    if report.state == LocalJobState.COMPLETED:
        problem = verify_package_result(job, report)
        if problem is not None:
            _record_failure(db, job, now=now, error=problem, settings=settings)
            return True
        job.exit_code = report.package_result.exit_code
        if job.exit_code == 0:
            job.units_done = job.total_units
            _finish(db, job, JobState.SUCCEEDED, now=now)
            add_log(db, job, "succeeded: exit code 0, outputs verified", at=now)
        else:
            _finish(db, job, JobState.FAILED, now=now, error=f"exited with code {job.exit_code}")
            add_log(db, job, f"failed: exited with code {job.exit_code} (not retried)", at=now)
        return True
    if report.state == LocalJobState.FAILED:
        error = report.error or "package failed on the node"
        if report.failure == FailureKind.WORKLOAD:
            if report.package_result is not None:
                job.exit_code = report.package_result.exit_code
            _finish(db, job, JobState.FAILED, now=now, error=error)
            add_log(db, job, f"failed: {error} (not retried)", at=now)
        else:
            _record_failure(db, job, now=now, error=error, settings=settings)
        return True
    if job.state == JobState.ASSIGNED and report.state in _STARTED:
        job.state = JobState.RUNNING
        job.started_at = job.started_at or now
        add_log(db, job, "running on node", at=now)
    return False


def _lock_groups_for_sync(db: Session, node: Node, request: JobSyncRequest, settings: Settings):
    """Lock, up front and in id order, every group this sync may change, so no group
    lock is ever waited for while a job lock is held (the lock order, gangs.py).

    That is: the gang of any job involved (every gang transition touches the gang); the
    array of a task whose report is terminal (its group is recomputed); and the array of
    any task this sync may requeue past its cap (lost by the node, or the node may not
    keep its jobs). Other array syncs take no group lock, so the many nodes working on
    one big array do not queue behind its group row."""
    from udcs_controller.nodes.service import user_code_unfit

    reported = {r.job_id for r in request.reports}
    terminal = {
        r.job_id
        for r in request.reports
        if r.state in (LocalJobState.COMPLETED, LocalJobState.FAILED)
    }
    inactive = node.admin_state != NodeAdminState.ACTIVE
    unfit = user_code_unfit(node, settings) is not None
    rows = db.execute(
        select(Job.id, Job.group_id, Job.gang, Job.package_digest).where(
            Job.group_id.is_not(None),
            or_(
                Job.id.in_(sorted(reported)),
                and_(Job.node_id == node.id, Job.state.in_(ACTIVE_JOB_STATES)),
            ),
        )
    ).all()
    needed = {
        group_id
        for job_id, group_id, gang, package in rows
        if gang
        or inactive
        or (package is not None and unfit)
        or job_id in terminal
        or job_id not in reported
    }
    if needed:
        db.scalars(
            select(JobGroup)
            .where(JobGroup.id.in_(sorted(needed)))
            .order_by(JobGroup.id)
            .with_for_update()
            .execution_options(populate_existing=True)
        ).all()


def sync_node_jobs(
    db: Session,
    node: Node,
    request: JobSyncRequest,
    *,
    now: datetime,
    settings: Settings,
    controller_started_at: datetime,
    address: str | None = None,
) -> JobSyncResponse:
    """One reconciling round trip. `address` is the client address the controller saw
    for this request (trusted-proxy aware); gang rendezvous use it."""
    from udcs_controller.jobs import gangs

    check_protocol(request.protocol_version)
    cancel: list[uuid.UUID] = []
    acknowledged: list[uuid.UUID] = []
    reported: set[uuid.UUID] = set()
    node_active = node.admin_state == NodeAdminState.ACTIVE
    if node.gang_network != request.capacity.gang_network:
        node.gang_network = request.capacity.gang_network  # what a gang may count on

    _lock_groups_for_sync(db, node, request, settings)
    # Before the reports: a rank of a gang released here is then reported stale, and its
    # node told to stop it, in this same response.
    gangs.release_stale(db, now=now, settings=settings)

    for report in request.reports:
        reported.add(report.job_id)
        job = db.get(Job, report.job_id, with_for_update=True, populate_existing=True)
        current = (
            job is not None
            and job.node_id == node.id
            and job.attempt == report.attempt
            and job.state in ACTIVE_JOB_STATES
        )
        if not current:
            already_recorded = (
                job is not None
                and job.node_id == node.id
                and job.attempt == report.attempt
                and job.state in TERMINAL_JOB_STATES
                and job.state != JobState.CANCELLED
                and report.state in (LocalJobState.COMPLETED, LocalJobState.FAILED)
            )
            (acknowledged if already_recorded else cancel).append(report.job_id)
            continue
        assert job is not None
        if job.gang:
            group = db.get(JobGroup, job.group_id)
            if report.gang_attempt is not None and report.gang_attempt != group.gang_attempt:
                # Fencing for the whole gang: this process belongs to an aborted attempt.
                cancel.append(job.id)
                continue
            job.delivered = True  # the node has seen its rank
        if job.package_digest is not None:
            from udcs_controller.nodes.service import user_code_unfit

            unfit = user_code_unfit(node, settings)
            if unfit:
                # Eligibility revoked, capability lost, image changed or the controller
                # flag switched off: stop the run here and let a fit node take it.
                _requeue(
                    db,
                    job,
                    now=now,
                    reason=f"node may no longer run user code: {unfit}",
                    settings=settings,
                )
                cancel.append(job.id)
                continue
        if not node_active:
            _requeue(
                db, job, now=now, reason=f"node is {node.admin_state.value}", settings=settings
            )
            cancel.append(job.id)
            continue
        if job.gang and report.state == LocalJobState.EVICTED:
            # A paused rank stalls its peers; an evicted one has stopped: restart all.
            _requeue(db, job, now=now, reason="evicted on its node", settings=settings)
            cancel.append(job.id)
            continue
        room = settings.job_log_lines_max - _log_count(db, job)
        if _apply_report(db, job, report, now=now, settings=settings, log_room=room):
            acknowledged.append(job.id)

    # Assigned here but not reported: the agent never received the assignment (lost
    # response) or lost the job itself. Requeue now rather than wait for the lease. A
    # gang rank the node has not reported yet is still being delivered: not lost.
    for job in db.scalars(
        select(Job)
        .where(Job.node_id == node.id, Job.state.in_(ACTIVE_JOB_STATES))
        .with_for_update()
        .execution_options(populate_existing=True)
    ).all():
        if job.id not in reported and job.state in ACTIVE_JOB_STATES and job.delivered:
            _requeue(db, job, now=now, reason="node no longer has this job", settings=settings)

    reap_expired_leases(db, now=now, settings=settings, controller_started_at=controller_started_at)

    assignments: list[JobAssignment] = []
    capacity = request.capacity
    if node_active and capacity.accept and capacity.slots > 0 and capacity.kinds:
        slots = min(capacity.slots, MAX_ASSIGNMENTS_PER_SYNC)
        memory = capacity.memory_available_mb
        # 1. ranks already claimed for this node, 2. a gang offer (which may form a gang
        # and reserves a slot while it stands), 3. ordinary jobs with what is left.
        delivered, need = gangs.deliver(db, node, capacity, limit=slots, settings=settings)
        slots -= len(delivered)
        memory -= need
        formed, used_slots, used_memory = gangs.offer(
            db,
            node,
            capacity,
            address=address,
            now=now,
            settings=settings,
            slots=slots,
            memory_mb=memory,
            running_by_owner=running_counts(db),
        )
        slots -= used_slots
        memory -= used_memory
        assignments = delivered + formed
        if slots > 0 and memory > 0:
            assignments += _assign(
                db, node, request, now=now, settings=settings, slots=slots, memory_mb=memory
            )
    else:
        gangs.withdraw(db, node)  # a node that takes no new work holds no gang offer
    return JobSyncResponse(
        assignments=assignments,
        cancel=cancel,
        acknowledged=acknowledged,
        lease_seconds=settings.job_lease_seconds,
    )


def _node_has_gpu(node: Node) -> bool:
    return node.inventory is not None and node.inventory.gpu_count > 0


def node_verified_appcontainer(node: Node) -> bool:
    """The node itself measured a working AppContainer (a real launch, not presence)."""
    if node.inventory is None:
        return False
    for item in node.inventory.inventory.get("isolation", []) or []:
        if item.get("name") == "appcontainer" and item.get("available") and item.get("verified"):
            return True
    return False


def package_mismatch(db: Session, node: Node, capacity, job: Job, settings: Settings) -> str | None:
    """Why this node must not receive this package job, or None if it may. Checked
    before the claim, so an incompatible node never holds the job (ADR 0003)."""
    from udcs_controller.nodes.service import user_code_unfit

    unfit = user_code_unfit(node, settings)
    if unfit:
        return unfit
    if not capacity.user_code:
        return "node does not offer user code"
    from udcs_controller.packages.models import Package

    package = db.get(Package, job.package_digest)
    if package is None:
        return "package missing"
    manifest = PackageManifest.model_validate(package.manifest)
    if capacity.python != manifest.python:
        return f"needs Python {manifest.python}, node offers {capacity.python}"
    if manifest.environment:
        env = db.get(Package, manifest.environment)
        if env is None or env.approved_at is None:
            return "environment no longer approved"
        env_manifest = PackageManifest.model_validate(env.manifest)
        if env_manifest.platform != capacity.platform:
            return f"environment is built for {env_manifest.platform}, node is {capacity.platform}"
        if env_manifest.python != capacity.python:
            return f"environment needs Python {env_manifest.python}"
    return None


def _owner_queue_order(db: Session, conditions: list, running_by_owner: Counter) -> list[uuid.UUID]:
    """The owners whose queued work this sync looks at, best first: the highest priority
    they have queued, then fewest jobs running, then their oldest queued job. One row per
    owner and no lock (PostgreSQL refuses FOR UPDATE with GROUP BY); the per-owner selects
    lock. Cost: one aggregate over the queued rows matching `conditions`."""
    rows = db.execute(
        select(Job.owner_id, func.max(Job.priority), func.min(Job.queued_at))
        .where(*conditions)
        .group_by(Job.owner_id)
    ).all()
    rows.sort(key=lambda r: (-r[1], running_by_owner[r[0]], r[2], str(r[0])))
    return [owner for owner, _top, _oldest in rows[:_OWNER_WINDOW]]


def _candidates(
    db: Session, conditions: list, owners: list[uuid.UUID], *, gpu_first: bool = False
) -> list[Job]:
    """At most _PER_OWNER_CANDIDATES queued jobs of each owner, in queue order, locked.
    `gpu_first` (a GPU node) puts GPU jobs first within a priority *before* the limit,
    so a deep queue of other work cannot hide them.

    One owner's deep queue (a 1000-task array) can therefore never fill the window and
    hide everyone else's work. One small select per owner rather than one query with a
    window function: PostgreSQL forbids FOR UPDATE together with window functions, and
    with SKIP LOCKED the LIMIT applies after skipping, so two concurrent syncs each get
    a full, disjoint set from the same owner."""
    found: list[Job] = []
    order = [Job.priority.desc()]
    if gpu_first:
        order.append(case((Job.kind == WorkloadClass.GPU, 0), else_=1))
    order += [Job.queued_at.asc(), Job.task_index.asc()]
    for owner in owners:
        found.extend(
            db.scalars(
                select(Job)
                .where(*conditions, Job.owner_id == owner)
                .order_by(*order)
                .limit(_PER_OWNER_CANDIDATES)
                .with_for_update(skip_locked=True)  # concurrent syncs see disjoint candidates
            ).all()
        )
    return found


def _assign(
    db: Session,
    node: Node,
    request: JobSyncRequest,
    *,
    now: datetime,
    settings: Settings,
    slots: int | None = None,
    memory_mb: int | None = None,
) -> list[JobAssignment]:
    """Claim queued ordinary jobs and array tasks for this node (never gang ranks: those
    are placed all at once, see gangs.py). `slots`/`memory_mb` override the offer when
    part of it was already used in this sync."""
    capacity = request.capacity
    kinds = set(capacity.kinds)
    if not _node_has_gpu(node):
        kinds.discard(WorkloadClass.GPU)  # never trust an offer the inventory cannot back
    if not kinds:
        return []
    available_mb = capacity.memory_available_mb if memory_mb is None else memory_mb
    conditions = [
        Job.state == JobState.QUEUED,
        Job.kind.in_(sorted(kinds)),
        Job.gang.is_(False),
        # Only jobs whose memory fits (the SQL form of memory_need), so a queue of jobs
        # too big for this node cannot hide the ones that fit.
        case(
            (or_(Job.kind == WorkloadClass.MEMORY, Job.package_digest.is_not(None)), Job.memory_mb),
            else_=64,
        )
        <= available_mb,
        # User code goes only to nodes that explicitly offer it (none do yet: ADR 0001
        # gates). User-code jobs need both the controller's kill switch and the node's own
        # flag; either one off means only catalog jobs are handed out.
        true()
        if settings.user_code_enabled and capacity.user_code
        else Job.package_digest.is_(None),
    ]
    # Fair share across users: among equal priorities, users with fewer jobs already
    # running go first (a running gang counts once per rank). A GPU node takes GPU work
    # first, because only GPU nodes can.
    running_by_owner = running_counts(db)
    has_gpu = WorkloadClass.GPU in kinds
    candidates = _candidates(
        db,
        conditions,
        _owner_queue_order(db, conditions, running_by_owner),
        gpu_first=has_gpu,
    )
    if not candidates:
        return []

    def in_owner_order(j: Job):
        gpu_first = 0 if (has_gpu and j.kind == WorkloadClass.GPU) else 1
        return (-j.priority, gpu_first, j.queued_at, j.task_index or 0)

    # One queue per owner. Each pick takes the head of the best-ranked owner, then
    # re-ranks only that owner (only its running count changed), so owners with equal
    # priority alternate within one sync instead of the oldest queue taking every slot.
    queues: dict[uuid.UUID, list[Job]] = {}
    for job in sorted(candidates, key=in_owner_order):
        queues.setdefault(job.owner_id, []).append(job)
    heads = dict.fromkeys(queues, 0)

    def owner_key(owner: uuid.UUID):
        priority, gpu_first, queued_at, index = in_owner_order(queues[owner][heads[owner]])
        return (priority, gpu_first, running_by_owner[owner], queued_at, index, str(owner))

    ranked = [(owner_key(owner), owner) for owner in queues]
    heapq.heapify(ranked)

    memory_left = capacity.memory_available_mb if memory_mb is None else memory_mb
    slots = min(capacity.slots if slots is None else slots, MAX_ASSIGNMENTS_PER_SYNC)
    assigned: list[JobAssignment] = []
    touched_groups: set[uuid.UUID] = set()
    while ranked and len(assigned) < slots:
        _key, owner = heapq.heappop(ranked)
        job = queues[owner][heads[owner]]
        heads[owner] += 1
        need = _try_claim(db, node, capacity, job, memory_left, now=now, settings=settings)
        if need is not None:
            running_by_owner[owner] += 1
        if heads[owner] < len(queues[owner]):
            heapq.heappush(ranked, (owner_key(owner), owner))
        if need is None:
            continue
        memory_left -= need
        ref = _checkpoint_ref(db, job)
        resume = f", resume from {ref.units_done} units" if ref else ""
        add_log(db, job, f"assigned (attempt {job.attempt}{resume})", at=now)
        task_count = None
        if job.group_id is not None:
            touched_groups.add(job.group_id)
            task_count = db.get(JobGroup, job.group_id).task_count
        assigned.append(
            JobAssignment(
                job_id=job.id,
                attempt=job.attempt,
                spec=spec_of(job, task_count=task_count),
                checkpoint=ref,
            )
        )
    for group_id in sorted(touched_groups):
        _mark_group_running(db, group_id, now=now)
    return assigned


def running_counts(db: Session) -> Counter:
    """Active (assigned or running) jobs per owner: the fair-share measure. A gang's
    ranks are ordinary job rows, so a running N-rank gang counts N for its owner."""
    return Counter(
        dict(
            db.execute(
                select(Job.owner_id, func.count())
                .where(Job.state.in_(ACTIVE_JOB_STATES))
                .group_by(Job.owner_id)
            ).all()
        )
    )


def memory_need(job: Job) -> int:
    return job.memory_mb if job.kind == WorkloadClass.MEMORY or job.package_digest else 64


def _try_claim(
    db: Session,
    node: Node,
    capacity: NodeJobCapacity,
    job: Job,
    memory_left: int,
    *,
    now: datetime,
    settings: Settings,
) -> int | None:
    """Claim one queued candidate for this node. Returns the memory it takes, or None
    when it does not fit here or another node got it first."""
    need = memory_need(job)
    if need > memory_left:
        return None
    if job.package_digest is not None and package_mismatch(db, node, capacity, job, settings):
        return None  # left queued for a node that fits; never claimed by this one
    # Atomic claim: two nodes syncing at once can never both get this job.
    claimed = db.execute(
        update(Job)
        .where(Job.id == job.id, Job.state == JobState.QUEUED)
        .values(
            state=JobState.ASSIGNED,
            node_id=node.id,
            attempt=Job.attempt + 1,
            assigned_at=now,
            lease_expires_at=now + settings.job_lease,
            updated_at=now,
            error=None,
        )
        .execution_options(synchronize_session=False)
    )
    if claimed.rowcount != 1:
        return None
    db.refresh(job)
    return need


# -- central checkpoints ---------------------------------------------------------------------


class CheckpointRejected(Exception):
    def __init__(self, status_code: int, detail: str) -> None:
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail


def _checkpoint_ref(db: Session, job: Job) -> CheckpointRef | None:
    checkpoint = db.get(JobCheckpoint, job.id)
    if checkpoint is None:
        return None
    return CheckpointRef(
        version=checkpoint.version,
        units_done=checkpoint.units_done,
        sha256=checkpoint.sha256,
        size=checkpoint.size,
    )


def _current_assignment(db: Session, node: Node, job_id: uuid.UUID, attempt: int) -> Job:
    job = db.get(Job, job_id, with_for_update=True)  # serializes uploads and requeues
    if (
        job is None
        or job.node_id != node.id
        or job.attempt != attempt
        or job.state not in ACTIVE_JOB_STATES
    ):
        # Fencing, as for reports: only the current attempt on its own node counts.
        raise CheckpointRejected(409, "not the current assignment of this job")
    return job


def store_checkpoint(
    db: Session, node: Node, job_id: uuid.UUID, upload: CheckpointUpload, *, now: datetime
) -> JobCheckpoint:
    """Validate, then atomically replace the job's checkpoint. Nothing is stored unless the
    whole payload arrived intact and is consistent, so the previous version survives any
    interrupted or corrupted upload."""
    job = _current_assignment(db, node, job_id, upload.attempt)
    try:
        payload = base64.b64decode(upload.payload_b64, validate=True)
    except (binascii.Error, ValueError):
        raise CheckpointRejected(422, "payload is not valid base64") from None
    if not payload or len(payload) > MAX_CHECKPOINT_BYTES:
        raise CheckpointRejected(422, "payload size out of bounds")
    if hashlib.sha256(payload).hexdigest() != upload.sha256:
        raise CheckpointRejected(422, "sha256 mismatch: truncated or corrupted upload")
    if job.package_digest is not None:
        # Package checkpoints are opaque bytes the package wrote itself (state/
        # checkpoint.bin). Integrity is the hash; their meaning belongs to the package.
        if upload.units_done != 0:
            raise CheckpointRejected(422, "package checkpoints carry no unit count")
        problem = None
    else:
        problem = validate_catalog_checkpoint(
            payload, units_done=upload.units_done, total_units=job.total_units
        )
    if problem is not None:
        raise CheckpointRejected(422, problem)

    existing = db.get(JobCheckpoint, job.id)
    if existing is not None:
        if (
            existing.attempt == upload.attempt
            and existing.uploader_version == upload.version
            and existing.sha256 == upload.sha256
        ):
            return existing  # a retried upload whose response was lost: idempotent
        if upload.units_done < existing.units_done:
            raise CheckpointRejected(409, "stale: older than the stored checkpoint")
        if existing.attempt == upload.attempt and upload.version <= existing.uploader_version:
            raise CheckpointRejected(409, "stale: version not newer than the stored one")
        existing.version += 1
        record = existing
    else:
        record = JobCheckpoint(job_id=job.id, version=1)
        db.add(record)
    record.attempt = upload.attempt
    record.node_id = node.id
    record.uploader_version = upload.version
    record.units_done = upload.units_done
    record.sha256 = upload.sha256
    record.size = len(payload)
    record.payload = payload
    record.created_at = now
    job.units_done = max(job.units_done, upload.units_done)
    db.flush()
    return record


def checkpoint_for_assignee(
    db: Session, node: Node, job_id: uuid.UUID, attempt: int
) -> JobCheckpoint:
    _current_assignment(db, node, job_id, attempt)
    checkpoint = db.get(JobCheckpoint, job_id)
    if checkpoint is None:
        raise CheckpointRejected(404, "no checkpoint stored for this job")
    return checkpoint
