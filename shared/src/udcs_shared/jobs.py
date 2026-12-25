"""Job contracts shared by the controller, the scheduler and the node agent.

Two kinds of job share this contract:
- catalog jobs: the built-in cpu / memory / disk / gpu synthetic workloads, measured
  in work units and verified by a closed-form checksum;
- package jobs (ADR 0002/0003): a researcher's registered package, run in AppContainer.
  They have no units and no checksum. Their result is the process exit code and an
  output manifest whose files were uploaded, hash-verified, by the executing attempt.
  User-code execution is disabled by default (controller flag, agent constant, and an
  administrator-set per-node eligibility flag).
- The agent *pulls* work. It asks for jobs only when its local protection envelope
  allows that workload class, and the governor can still throttle, pause or evict
  any job afterwards. The controller never pushes work past local protection.
- Each assignment carries an `attempt`, a fencing token. A report for an older
  attempt is stale and ignored, and the agent is told to cancel it.
- A lease that is not renewed (node offline, agent lost the job) is requeued.
  Delivery is at-least-once, and only the current attempt's result is accepted.
"""

from __future__ import annotations

import ipaddress
from enum import StrEnum
from typing import Annotated
from uuid import UUID

from pydantic import FailFast, Field, field_validator, model_serializer

from udcs_shared.contract import Contract as _Contract
from udcs_shared.protection import WorkloadClass

MAX_TOTAL_UNITS = 10_000_000
MAX_REPORTS_PER_SYNC = 64
MAX_LOG_LINES_PER_REPORT = 50
MAX_ASSIGNMENTS_PER_SYNC = 8
MAX_GROUP_TASKS = 1000  # tasks in one array (ADR 0005)
MIN_GANG_RANKS = 2  # ranks in one gang (ADR 0005 section 2)
MAX_GANG_RANKS = 16
MAX_CHECKPOINT_BYTES = 1 * 2**20  # one atomic upload; larger state needs chunking (future)


class JobState(StrEnum):
    QUEUED = "queued"
    ASSIGNED = "assigned"  # claimed by a node; not yet confirmed running there
    RUNNING = "running"  # the node reports it (it may be locally paused or throttled)
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    CANCELLED = "cancelled"


TERMINAL_JOB_STATES = frozenset({JobState.SUCCEEDED, JobState.FAILED, JobState.CANCELLED})


class GroupMode(StrEnum):
    """ADR 0005."""

    ARRAY = "array"  # independent tasks, each scheduled on its own
    GANG = "gang"  # ranks that run at the same time, each on a different node, or not at all


class GroupState(StrEnum):
    QUEUED = "queued"  # no task has started
    RUNNING = "running"  # at least one task has been assigned; not all are finished
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    CANCELLED = "cancelled"


TERMINAL_GROUP_STATES = frozenset({GroupState.SUCCEEDED, GroupState.FAILED, GroupState.CANCELLED})


class LocalJobState(StrEnum):
    """What the agent's workload manager says. The governor decides these, not the controller."""

    STAGING = "staging"  # package jobs: fetching and verifying the package before it runs
    UPLOADING = "uploading"  # package jobs: process tree gone, outputs being uploaded
    WAITING = "waiting"
    RUNNING = "running"
    THROTTLED = "throttled"
    PAUSED = "paused"
    CHECKPOINTING = "checkpointing"
    EVICTED = "evicted"
    COMPLETED = "completed"
    FAILED = "failed"


class FailureKind(StrEnum):
    """Who a failure belongs to, which decides whether it is retried."""

    INFRASTRUCTURE = "infrastructure"  # node, staging, isolation, transfer: retried elsewhere
    WORKLOAD = "workload"  # the package itself (exit code, limits): final, never retried


class PackageRunLimits(_Contract):
    """Effective limits for one package run: the package's own, capped by the
    controller's policy. The node enforces them; the controller re-checks outputs."""

    max_runtime_seconds: int = Field(ge=1, le=7 * 86_400)
    max_output_bytes: int = Field(ge=0)
    max_output_files: int = Field(ge=0)
    max_output_entries: int = Field(ge=1)
    max_output_depth: int = Field(ge=1)


class JobSpec(_Contract):
    """A catalog workload or a package run. Fields are bounded, so no spec can describe
    unbounded work. For package jobs `total_units` is 1 and carries no meaning."""

    kind: WorkloadClass
    total_units: int = Field(ge=1, le=MAX_TOTAL_UNITS, description="units of ~50 ms of work")
    memory_mb: int = Field(default=256, ge=16, le=4096, description="memory-class buffer size")
    package: str | None = Field(
        default=None,
        pattern=r"^[0-9a-f]{64}$",
        description="user-code package digest (ADR 0002); `kind` is then its resource class",
    )
    limits: PackageRunLimits | None = Field(default=None, description="package jobs only")
    task_index: int | None = Field(
        default=None, ge=0, lt=MAX_GROUP_TASKS, description="array tasks only: 0-based index"
    )
    task_count: int | None = Field(
        default=None, ge=1, le=MAX_GROUP_TASKS, description="array tasks only: tasks in the array"
    )

    @model_serializer(mode="wrap")
    def _omit_absent_task_fields(self, handler):
        # Old agents validate with extra="forbid": ordinary jobs must serialize exactly as
        # before M6a, so the two new keys appear only on array tasks.
        data = handler(self)
        for key in ("task_index", "task_count"):
            if data.get(key) is None:
                data.pop(key, None)
        return data


class JobResult(_Contract):
    """Produced by the catalog workload. `checksum` = sum of i*i for every unit index i
    processed. A lost or duplicated unit across checkpoint/resume changes it.
    It detects bugs, not a malicious node: a node can compute it without doing the work."""

    units: int = Field(ge=0, le=MAX_TOTAL_UNITS)
    checksum: str = Field(pattern=r"^[0-9]{1,30}$")


def expected_checksum(units: int) -> int:
    """Closed form of sum(i*i for i in range(units)), so the controller checks it in O(1)."""
    n = units
    return (n - 1) * n * (2 * n - 1) // 6 if n > 0 else 0


class PackageResult(_Contract):
    """How a package run ended, reported once its whole process tree has exited and
    its outputs are uploaded. `outputs_sha256` names the exact output manifest the node
    reported for this attempt, so a report cannot point at another attempt's outputs."""

    exit_code: int | None = Field(ge=-(2**31), le=2**32 - 1, description="None: killed by UDCS")
    outputs_sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    files: int = Field(default=0, ge=0)
    bytes: int = Field(default=0, ge=0)
    reason: str = Field(default="", max_length=200, description="e.g. runtime limit exceeded")


class JobLogLine(_Contract):
    age_seconds: float = Field(ge=0, le=86_400, description="how long ago, on the agent's clock")
    message: str = Field(min_length=1, max_length=200)


class AgentJobReport(_Contract):
    job_id: UUID
    attempt: int = Field(ge=1)
    gang_attempt: int | None = Field(
        default=None,
        ge=1,
        description="gang ranks only: the gang attempt the rank was started for; an older "
        "one than the controller's is stale and the rank is told to cancel",
    )
    state: LocalJobState
    units_done: int = Field(ge=0, le=MAX_TOTAL_UNITS)
    cpu_seconds: float = Field(default=0, ge=0)
    memory_bytes: int = Field(default=0, ge=0)
    result: JobResult | None = None
    package_result: PackageResult | None = None
    failure: FailureKind = FailureKind.INFRASTRUCTURE
    error: str | None = Field(default=None, max_length=300)
    logs: Annotated[list[JobLogLine], FailFast()] = Field(
        default_factory=list, max_length=MAX_LOG_LINES_PER_REPORT
    )

    @model_serializer(mode="wrap")
    def _omit_absent_gang_attempt(self, handler):
        # Only gang ranks carry it, so every other report serializes exactly as before M6b.
        data = handler(self)
        if data.get("gang_attempt") is None:
            data.pop("gang_attempt", None)
        return data


class NodeJobCapacity(_Contract):
    """The agent's offer for *new* work, derived from its current protection envelope."""

    accept: bool
    slots: int = Field(ge=0, le=MAX_ASSIGNMENTS_PER_SYNC)
    kinds: Annotated[list[WorkloadClass], FailFast()] = Field(default_factory=list, max_length=4)
    memory_available_mb: int = Field(ge=0, le=10_000_000)
    reason: str = Field(default="", max_length=64, description="why nothing is accepted")
    user_code: bool = Field(
        default=False, description="the node accepts user-code packages (off until ADR gates pass)"
    )
    python: str | None = Field(
        default=None, pattern=r"^3\.[0-9]{1,2}$", description="interpreter packages would run on"
    )
    platform: str | None = Field(
        default=None, pattern=r"^[a-z0-9_]{1,32}$", description="e.g. win_amd64"
    )
    gang_network: bool = Field(
        default=False,
        description="the node can confine a package gang rank's network to its peers (M6c)",
    )

    @model_serializer(mode="wrap")
    def _omit_gang_network_when_false(self, handler):
        # An old controller validates with extra="forbid": a node that does not offer gang
        # networking must serialize exactly as before M6c.
        data = handler(self)
        if not data.get("gang_network"):
            data.pop("gang_network", None)
        return data


class JobSyncRequest(_Contract):
    protocol_version: int = Field(ge=1, le=1000)
    reports: Annotated[list[AgentJobReport], FailFast()] = Field(
        default_factory=list, max_length=MAX_REPORTS_PER_SYNC
    )
    capacity: NodeJobCapacity


class CheckpointRef(_Contract):
    """A centrally stored checkpoint the new assignee should resume from."""

    version: int = Field(ge=1, description="increases with every accepted upload")
    units_done: int = Field(ge=0, le=MAX_TOTAL_UNITS)
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    size: int = Field(ge=1, le=MAX_CHECKPOINT_BYTES)


def _ip_text(value: str) -> str:
    """A bare IPv4/IPv6 address in its normal form (never a host name or a port)."""
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        raise ValueError(f"{value!r} is not an IP address") from None


class GangInfo(_Contract):
    """A gang rank's place in its gang, fixed by the controller when the gang formed
    (ADR 0005 section 2). The rank's process blocks in its framework's rendezvous until
    the other ranks connect; MASTER_ADDR/MASTER_PORT are rank 0's address and port."""

    group_id: UUID
    gang_attempt: int = Field(ge=1, description="fencing token of the whole gang")
    rank: int = Field(ge=0, lt=MAX_GANG_RANKS)
    world_size: int = Field(ge=MIN_GANG_RANKS, le=MAX_GANG_RANKS)
    master_addr: str = Field(max_length=45, description="rank 0's node address")
    master_port: int = Field(ge=1024, le=65535, description="rank 0's assigned port")
    my_port: int = Field(ge=1024, le=65535, description="this rank's assigned port")
    peers: list[str] = Field(
        min_length=MIN_GANG_RANKS,
        max_length=MAX_GANG_RANKS,
        description="every rank's node address, indexed by rank",
    )

    @field_validator("master_addr")
    @classmethod
    def _master_is_ip(cls, value: str) -> str:
        return _ip_text(value)

    @field_validator("peers")
    @classmethod
    def _peers_are_ips(cls, value: list[str]) -> list[str]:
        return [_ip_text(v) for v in value]


class JobAssignment(_Contract):
    job_id: UUID
    attempt: int = Field(ge=1)
    spec: JobSpec
    checkpoint: CheckpointRef | None = Field(
        default=None, description="resume from this; download it before starting"
    )
    gang: GangInfo | None = Field(default=None, description="gang ranks only: the rendezvous")

    @model_serializer(mode="wrap")
    def _omit_absent_gang(self, handler):
        # Old agents validate with extra="forbid": anything but a gang rank must serialize
        # exactly as before M6b.
        data = handler(self)
        if data.get("gang") is None:
            data.pop("gang", None)
        return data


class CheckpointUpload(_Contract):
    """Uploaded by the node holding the current attempt. Atomic: the controller stores it
    only if the hash matches and it passes validation, so a truncated or interrupted
    upload can never replace the previous good version."""

    attempt: int = Field(ge=1)
    version: int = Field(ge=1, description="the uploader's own counter; must increase")
    units_done: int = Field(ge=0, le=MAX_TOTAL_UNITS)
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    payload_b64: str = Field(min_length=4, max_length=(MAX_CHECKPOINT_BYTES * 4) // 3 + 8)


class CheckpointDownload(_Contract):
    version: int = Field(ge=1)
    units_done: int = Field(ge=0, le=MAX_TOTAL_UNITS)
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    payload_b64: str


def validate_catalog_checkpoint(payload: bytes, *, units_done: int, total_units: int) -> str | None:
    """None if `payload` is a consistent catalog checkpoint for `units_done`, else why not.
    The catalog workload checkpoints {"units_done", "checksum"}, where checksum is the sum
    of i*i over the units done so far. It must equal the closed form for that prefix."""
    import json

    try:
        data = json.loads(payload.decode("utf-8"))
        done, checksum = int(data["units_done"]), int(data.get("checksum", -1))
    except (ValueError, KeyError, TypeError, UnicodeDecodeError, AttributeError):
        return "checkpoint is not valid catalog JSON"
    if done != units_done:
        return f"checkpoint says {done} units, upload claims {units_done}"
    if not 0 <= done <= total_units:
        return f"checkpoint units {done} outside 0..{total_units}"
    if checksum != expected_checksum(done):
        return "checkpoint checksum does not match its unit count"
    return None


class JobSyncResponse(_Contract):
    assignments: list[JobAssignment] = Field(
        default_factory=list, max_length=MAX_ASSIGNMENTS_PER_SYNC
    )
    cancel: list[UUID] = Field(
        default_factory=list, max_length=MAX_REPORTS_PER_SYNC, description="stop and discard"
    )
    acknowledged: list[UUID] = Field(
        default_factory=list,
        max_length=MAX_REPORTS_PER_SYNC,
        description="terminal reports the controller has recorded; the agent may clean up",
    )
    lease_seconds: int = Field(ge=10, le=3600)
