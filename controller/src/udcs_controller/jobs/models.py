"""Job queue tables. All scheduling state lives here, so a controller restart loses nothing."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    BigInteger,
    Boolean,
    Float,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    String,
    Uuid,
    false,
    true,
)
from sqlalchemy.orm import Mapped, mapped_column

from udcs_controller.database.base import Base, JSONType, UTCDateTime, str_enum
from udcs_shared.jobs import GroupMode, GroupState, JobState
from udcs_shared.protection import WorkloadClass


class Job(Base):
    __tablename__ = "jobs"
    __table_args__ = (
        Index("ix_jobs_state_priority_queued_at", "state", "priority", "queued_at"),
        # keyset paging of GET /jobs: newest first within an owner
        Index("ix_jobs_owner_created_id", "owner_id", "created_at", "id"),
        # one task per index in a group; plain jobs (NULL, NULL) never collide
        Index("uq_jobs_group_task", "group_id", "task_index", unique=True),
        # the scheduler reads queued work per owner (fair share with deep array queues)
        Index("ix_jobs_state_owner_priority", "state", "owner_id", "priority", "queued_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    owner_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), index=True
    )
    name: Mapped[str] = mapped_column(String(128), default="")
    kind: Mapped[WorkloadClass] = mapped_column(str_enum(WorkloadClass, "job_kind"))
    total_units: Mapped[int] = mapped_column(Integer)
    memory_mb: Mapped[int] = mapped_column(Integer)
    priority: Mapped[int] = mapped_column(Integer, default=0)
    state: Mapped[JobState] = mapped_column(str_enum(JobState, "job_state"))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime())
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime())
    queued_at: Mapped[datetime] = mapped_column(UTCDateTime())
    # `attempt` is the fencing token: it increases on every assignment, and a report
    # carrying an older value is stale.
    attempt: Mapped[int] = mapped_column(Integer, default=0)
    failures: Mapped[int] = mapped_column(Integer, default=0)
    requeues: Mapped[int] = mapped_column(Integer, default=0)
    node_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("nodes.id", ondelete="SET NULL"), nullable=True, index=True
    )
    assigned_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    started_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    lease_expires_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    units_done: Mapped[int] = mapped_column(Integer, default=0)
    local_state: Mapped[str | None] = mapped_column(String(32), nullable=True)
    cpu_seconds: Mapped[float] = mapped_column(Float, default=0.0)
    memory_bytes: Mapped[int] = mapped_column(BigInteger, default=0)
    result: Mapped[dict[str, Any] | None] = mapped_column(JSONType, nullable=True)
    error: Mapped[str | None] = mapped_column(String(300), nullable=True)
    # User code (ADR 0002): the package to run, and what it produced. Both are None for
    # catalog jobs. Package jobs are only accepted while user code is enabled.
    package_digest: Mapped[str | None] = mapped_column(
        ForeignKey("packages.digest", ondelete="RESTRICT"), nullable=True, index=True
    )
    output_manifest: Mapped[dict[str, Any] | None] = mapped_column(JSONType, nullable=True)
    # Package jobs: effective limits (package capped by policy, fixed at submission)
    # and the process exit code of the attempt that finished it.
    run_limits: Mapped[dict[str, Any] | None] = mapped_column(JSONType, nullable=True)
    exit_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    # When the controller last applied a report from the assigned node for the current
    # attempt. Bookkeeping only: fenced reports never move it, a requeue clears it.
    last_report_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    # Task arrays (ADR 0005): a task is an ordinary job that also belongs to a group.
    # Both are None for a plain job. Deleting a group deletes its tasks.
    group_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("job_groups.id", ondelete="CASCADE"), nullable=True, index=True
    )
    task_index: Mapped[int | None] = mapped_column(Integer, nullable=True)
    # Gangs (ADR 0005 section 2, M6b). `gang` marks a rank (never changes); the ordinary
    # scheduler skips these rows, the gang formation step places them all at once.
    # `delivered` is false while a claimed rank has not been reported by its node yet, so
    # the "node no longer has this job" sweep leaves it alone until the node has seen it.
    gang: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    delivered: Mapped[bool] = mapped_column(Boolean, default=True, server_default=true())


class JobGroup(Base):
    """A parent record for tasks (ADR 0005). Tasks are `jobs` rows with `group_id`, so
    leases, `attempt` fencing, retries, checkpoints and results are all the job machinery.

    `state` is derived from the tasks and recomputed whenever one reaches a terminal
    state (see service.refresh_group); it is stored so listings need no aggregate.
    The `gang_*` and `rendezvous` columns are used by gangs only (M6b)."""

    __tablename__ = "job_groups"
    __table_args__ = (
        # keyset paging of GET /job-groups: newest first within an owner
        Index("ix_job_groups_owner_created_id", "owner_id", "created_at", "id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    owner_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))
    name: Mapped[str] = mapped_column(String(128), default="")
    mode: Mapped[GroupMode] = mapped_column(str_enum(GroupMode, "group_mode"))
    task_count: Mapped[int] = mapped_column(Integer)
    # Array only: more failed tasks than this cancels the rest and fails the group.
    max_failures: Mapped[int | None] = mapped_column(Integer, nullable=True)
    state: Mapped[GroupState] = mapped_column(str_enum(GroupState, "group_state"))
    template: Mapped[dict[str, Any]] = mapped_column(JSONType)  # the per-task spec as submitted
    priority: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime())
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime())
    finished_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    # Gangs: fencing token for the whole gang (increases at every formation), the
    # rendezvous fixed at formation (None while queued), and how often the gang was
    # requeued as a whole. Unused by arrays.
    gang_attempt: Mapped[int] = mapped_column(Integer, default=0)
    rendezvous: Mapped[dict[str, Any] | None] = mapped_column(JSONType, nullable=True)
    gang_requeues: Mapped[int] = mapped_column(Integer, default=0)
    # Formation-timeout releases (not failures); capped by gang_max_releases.
    gang_releases: Mapped[int] = mapped_column(Integer, default=0, server_default="0")


class GangOffer(Base):
    """A node that could run one rank of a queued gang said so (ADR 0005 section 2).

    Nothing is claimed by an offer. When offers from `task_count` distinct eligible nodes
    are fresh at once, the gang is formed in one transaction and the offers consumed. A
    node holds at most one offer at a time (a new one replaces its others). `address` is
    the controller-observed address of the offering sync, used for the rendezvous."""

    __tablename__ = "gang_offers"

    group_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("job_groups.id", ondelete="CASCADE"), primary_key=True
    )
    node_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("nodes.id", ondelete="CASCADE"), primary_key=True, index=True
    )
    offered_at: Mapped[datetime] = mapped_column(UTCDateTime())
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime())
    address: Mapped[str] = mapped_column(String(45))
    # SHA-256 hex of the inventory GPU name(s): fixed length whatever the inventory holds.
    gpu_model: Mapped[str | None] = mapped_column(String(64), nullable=True)


class JobLog(Base):
    __tablename__ = "job_logs"

    id: Mapped[int] = mapped_column(
        BigInteger().with_variant(Integer, "sqlite"), primary_key=True, autoincrement=True
    )
    job_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("jobs.id", ondelete="CASCADE"), index=True)
    at: Mapped[datetime] = mapped_column(UTCDateTime())
    attempt: Mapped[int] = mapped_column(Integer)
    source: Mapped[str] = mapped_column(String(16))  # "controller" | "agent"
    message: Mapped[str] = mapped_column(String(200))


class JobCheckpoint(Base):
    """The latest accepted checkpoint of a job, kept centrally so any node can resume it.

    There is one row per job, replaced atomically under the job's row lock. A version is
    accepted only from the node holding the current attempt, with a matching SHA-256 and
    a valid payload, and with progress that never moves backwards.
    """

    __tablename__ = "job_checkpoints"

    job_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("jobs.id", ondelete="CASCADE"), primary_key=True
    )
    version: Mapped[int] = mapped_column(Integer)  # controller-side, increases per upload
    attempt: Mapped[int] = mapped_column(Integer)  # which attempt produced it
    node_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("nodes.id", ondelete="SET NULL"), nullable=True
    )
    uploader_version: Mapped[int] = mapped_column(Integer)  # the agent's own counter
    units_done: Mapped[int] = mapped_column(Integer)
    sha256: Mapped[str] = mapped_column(String(64))
    size: Mapped[int] = mapped_column(Integer)
    payload: Mapped[bytes] = mapped_column(LargeBinary)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime())
