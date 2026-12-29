from __future__ import annotations

import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

from udcs_shared.contract import BoundedModel
from udcs_shared.jobs import (
    MAX_GROUP_TASKS,
    MAX_TOTAL_UNITS,
    GroupMode,
    GroupState,
    JobResult,
    JobState,
)
from udcs_shared.protection import WorkloadClass


class JobTemplate(BoundedModel):
    """What a job runs: shared by POST /jobs and the per-task template of a group."""

    kind: WorkloadClass = Field(description="catalog workload, or a package's resource class")
    total_units: int | None = Field(
        default=None, ge=1, le=MAX_TOTAL_UNITS, description="catalog jobs only (required there)"
    )
    memory_mb: int = Field(default=256, ge=16, le=4096)
    priority: int = Field(default=0, ge=0, le=100, description="above 0 requires manage_jobs")
    package: str | None = Field(
        default=None,
        pattern=r"^[0-9a-f]{64}$",
        description="a registered user-code package; refused while user code is disabled",
    )


class JobCreate(JobTemplate):
    name: str = Field(default="", max_length=128)


class JobGroupCreate(BoundedModel):
    # Tasks are named "<name>[<index>]" and a job name holds 128 characters.
    name: str = Field(default="", max_length=120)
    mode: GroupMode = Field(
        description="`array`: independent tasks; `gang`: ranks that run at once on distinct "
        "nodes (2-16, package jobs; catalog only under the gang_allow_catalog test setting)"
    )
    tasks: int = Field(
        ge=1, le=MAX_GROUP_TASKS, description="tasks in the array, or ranks in the gang"
    )
    template: JobTemplate = Field(description="the spec every task runs; priority applies to all")
    max_failures: int | None = Field(
        default=None,
        ge=0,
        le=MAX_GROUP_TASKS,
        description="arrays only: more failed tasks than this cancels the rest and fails "
        "the group (a gang fails at its first failed rank)",
    )


class JobOut(BaseModel):
    id: uuid.UUID
    name: str
    owner_id: uuid.UUID
    kind: WorkloadClass
    total_units: int
    memory_mb: int
    priority: int
    state: JobState
    local_state: str | None = Field(description="as the node's governor sees it (e.g. paused)")
    progress: float = Field(ge=0, le=1)
    units_done: int
    attempt: int
    failures: int
    requeues: int
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None
    cpu_seconds: float
    memory_bytes: int
    error: str | None
    exit_code: int | None = Field(default=None, description="package jobs: the process exit code")
    node_id: uuid.UUID | None = Field(default=None, description="shown only to manage_jobs")
    package: str | None = Field(default=None, description="user-code package digest, if any")
    last_report_at: datetime | None = Field(
        default=None,
        description="when the controller last applied the assigned node's report; "
        "null while queued",
    )
    group_id: uuid.UUID | None = Field(default=None, description="group tasks: the parent group")
    task_index: int | None = Field(
        default=None, description="group tasks: 0-based index (a gang rank's rank)"
    )
    gang: bool = Field(default=False, description="a rank of a gang")
    waiting: str | None = Field(
        default=None,
        description="one job only, for a GPU job that has not started or is on hold: "
        "possible causes. Fixed text unless the caller manages jobs",
    )


class JobLogOut(BaseModel):
    id: int = Field(description="increasing; pass the last one as ?after= to page or follow")
    at: datetime
    attempt: int
    source: str
    message: str


class JobResultOut(BaseModel):
    job_id: uuid.UUID
    result: JobResult
    verified: bool = Field(description="checksum matched the closed form for total_units")


class GangRankOut(BaseModel):
    rank: int
    job_id: uuid.UUID
    state: JobState
    delivered: bool = Field(description="its node has reported it (false while forming)")
    port: int | None = Field(description="port assigned for the current gang attempt")
    node_id: uuid.UUID | None = Field(default=None, description="shown only to manage_jobs")
    address: str | None = Field(default=None, description="shown only to manage_jobs")


class GangOut(BaseModel):
    phase: Literal["waiting", "forming", "running", "finished"] = Field(
        description="waiting: collecting offers; forming: claimed, not every rank started; "
        "running: every rank started"
    )
    world_size: int
    gang_attempt: int = Field(description="increases at every formation; 0 = never formed")
    gang_requeues: int
    max_requeues: int
    offers: int = Field(description="fresh offers from nodes (while waiting)")
    master_port: int | None
    formed_at: datetime | None
    ranks: list[GangRankOut]


class JobGroupOut(BaseModel):
    id: uuid.UUID
    name: str
    owner_id: uuid.UUID
    mode: GroupMode
    state: GroupState
    task_count: int
    max_failures: int | None
    priority: int
    template: dict
    counts: dict[str, int] = Field(description="tasks per state; every state is present")
    progress: float = Field(ge=0, le=1, description="succeeded tasks / task_count")
    failed_tasks: list[int] = Field(description="indices of the tasks that failed")
    created_at: datetime
    updated_at: datetime
    finished_at: datetime | None
    gang: GangOut | None = Field(default=None, description="gangs only: rendezvous state")
