"""Controller jobs on the node: offer capacity, run assignments, report back.

This links the controller's scheduler to the local workload manager, and it never
overrides local protection:
- The capacity offer comes from the governor's current envelope. While the student
  needs the machine (pressure, CONSTRAINED, PROTECTED or MAINTENANCE), nothing new
  is accepted.
- An accepted job is just another workload to the governor. It throttles, pauses
  and evicts it exactly as it would any other workload.
- All changes to workloads go through the manager's request queue (single writer).
  This module only reads manager snapshots.

`DATA_DIR/jobs/assignments.json` is written before a workload is created. After an
agent restart, every job is therefore either still reported (and resumes from its
checkpoint) or recreated.
"""

from __future__ import annotations

import base64
import binascii
import functools
import hashlib
import json
import logging
import os
import sys
import sysconfig
import threading
import time
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import Any, Protocol

from pydantic import ValidationError

from udcs_agent import gang_network, package_runs
from udcs_agent.communication.client import ControllerUnavailable, ProtocolError
from udcs_agent.governor.engine import AdmissionView
from udcs_agent.packages import NodeCache
from udcs_agent.workloads.manager import WorkloadManager, WorkloadSpec
from udcs_shared.agent_api import PROTOCOL_VERSION
from udcs_shared.jobs import (
    MAX_ASSIGNMENTS_PER_SYNC,
    MAX_CHECKPOINT_BYTES,
    MAX_LOG_LINES_PER_REPORT,
    AgentJobReport,
    CheckpointDownload,
    CheckpointUpload,
    FailureKind,
    GangInfo,
    JobLogLine,
    JobResult,
    JobSyncRequest,
    JobSyncResponse,
    LocalJobState,
    NodeJobCapacity,
    PackageResult,
    PackageRunLimits,
    validate_catalog_checkpoint,
)
from udcs_shared.protection import ProtectionLevel, WorkloadClass
from udcs_shared.transfer import is_reparse

logger = logging.getLogger(__name__)

WORKLOAD_PREFIX = "job-"
# User code stays off on every node until ADR 0001's remaining gates pass. It is a
# constant, not configuration, so it cannot be switched on by a config file on a lab PC.
# Even when it is on, a node runs packages only with a verified AppContainer, and the
# controller sends them only to nodes an administrator made eligible (ADR 0003).
USER_CODE_ENABLED = False
NODE_PYTHON = f"{sys.version_info.major}.{sys.version_info.minor}"  # what packages run on
NODE_PLATFORM = sysconfig.get_platform().replace("-", "_").replace(".", "_")


def running_as_local_system() -> bool:
    """True when the agent runs as LocalSystem (the installed service).

    Measured with the exposure audit on Windows build 26300: an AppContainer launched by
    an agent running as the *interactive user* can stop that user's per-user services
    and open the student's WinSta0 Default desktop, because the user's SID is in the
    sandbox token. As SYSTEM, a private window station is created and the student's
    per-user services are not the token's. User code is therefore never offered from
    an interactive agent.
    """
    if sys.platform != "win32":
        return False
    try:
        from udcs_agent.winplat import appcontainer as ac

        return ac.current_user_sid() == "S-1-5-18"
    except OSError:
        return False


def user_code_offered(isolation: str) -> bool:
    return USER_CODE_ENABLED and isolation == "appcontainer" and running_as_local_system()


READD_AFTER_SECONDS = 10.0
# How long one sync waits for a package to be staged before carrying on. Staging runs on
# its own thread: a PyTorch environment takes minutes, and heartbeats and lease renewals
# must not wait for it. Small packages still finish within the sync that accepted them.
STAGING_WAIT_SECONDS = 5.0
_NO_NEW_WORK_LEVELS = {
    ProtectionLevel.CONSTRAINED,
    ProtectionLevel.PROTECTED,
    ProtectionLevel.MAINTENANCE,
}
_PRESSURE = ("cpu_pressure", "memory_pressure", "paging", "signals_unavailable")


class JobController(Protocol):
    def sync_jobs(self, request: JobSyncRequest) -> JobSyncResponse: ...
    def put_checkpoint(self, job_id: uuid.UUID, upload: CheckpointUpload) -> None: ...
    def get_checkpoint(self, job_id: uuid.UUID, attempt: int) -> CheckpointDownload: ...


def workload_id(job_id: uuid.UUID) -> str:
    return f"{WORKLOAD_PREFIX}{job_id.hex}"


class _Staging:
    """One `package_runs.prepare` on a daemon thread. Only the download and staging run
    there; the sync thread reads the outcome and owns all job state."""

    def __init__(self, job_id: str, attempt: int, prepare: Callable[..., Any]) -> None:
        self.job_id, self.attempt = job_id, attempt
        self.cancel = threading.Event()  # checked between files
        self.run: Any = None
        self.error: BaseException | None = None
        self.thread = threading.Thread(
            target=self._work, args=(prepare,), name="udcs-staging", daemon=True
        )
        self.thread.start()

    def _work(self, prepare: Callable[..., Any]) -> None:
        try:
            self.run = prepare(cancel=self.cancel)
        except BaseException as exc:  # noqa: BLE001 - re-raised on the sync thread
            self.error = exc

    def result(self) -> Any:
        if self.error is not None:
            raise self.error
        return self.run


def _gang_fields(gang: dict[str, Any] | None) -> dict[str, Any]:
    """WorkloadSpec fields for a gang rank (the package's torch.distributed variables)."""
    if not gang:
        return {}
    info = GangInfo.model_validate(gang)
    return {
        "gang_rank": info.rank,
        "gang_world_size": info.world_size,
        "gang_master_addr": info.master_addr,
        "gang_master_port": info.master_port,
        "gang_port": info.my_port,
        "gang_attempt": info.gang_attempt,
    }


class JobSync:
    def __init__(
        self,
        data_dir: Path,
        *,
        snapshot: Callable[[str], dict[str, dict[str, Any]]],
        admission: Callable[[], AdmissionView | None],
        has_gpu: bool,
        max_jobs: int = 2,
        checkpoint_upload_seconds: float = 15.0,
        isolation: str = "host",
        network: gang_network.GangNetwork | None = None,
        clock: Callable[[], float] = time.monotonic,
        wall_clock: Callable[[], float] = time.time,
    ) -> None:
        self.data_dir = data_dir
        self._upload_every = checkpoint_upload_seconds
        # Measured on this node at start-up: "appcontainer" only if a real launch passed.
        self._isolation = isolation
        self._network = network  # M6c; None: no gang networking
        self._uploaded_units: dict[str, int] = {}  # per job, this process
        self._last_upload: dict[str, float] = {}
        self._notes: dict[str, list[str]] = {}  # extra log lines for the next report
        self._snapshot = snapshot
        self._admission = admission
        self._has_gpu = has_gpu
        self._max_jobs = max(0, min(max_jobs, MAX_ASSIGNMENTS_PER_SYNC))
        self._clock = clock
        self._wall = wall_clock
        self._path = data_dir / "jobs" / "assignments.json"
        self._assignments: dict[str, dict[str, Any]] = self._load()
        self._log_cursor: dict[str, float] = {}  # manager event times are per-process
        self._pending_cursor: dict[str, float] = {}
        self._last_offer = ""
        self._refused: dict[str, int] = {}  # user-code assignments refused, until acknowledged
        self._stale_staging: set[str] = set()
        self._staging_removal_due: set[str] = set()
        self._staging: _Staging | None = None  # one at a time: they share the blob cache

    # -- persistence ---------------------------------------------------------------------------

    def _load(self) -> dict[str, dict[str, Any]]:
        try:
            data = json.loads(self._path.read_text(encoding="utf-8"))
            return {str(uuid.UUID(k)): dict(v) for k, v in data.items()}
        except FileNotFoundError:
            return {}
        except (ValueError, TypeError, AttributeError):
            logger.error("job assignment file is corrupt; starting empty (jobs will be requeued)")
            return {}

    def _save(self) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self._path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self._assignments, indent=1), encoding="utf-8")
        os.replace(tmp, self._path)

    def set_isolation(self, level: str) -> None:
        """Applies to jobs accepted from now on; running jobs keep the level they began with."""
        self._isolation = level

    def set_has_gpu(self, has_gpu: bool) -> None:
        """Follow the latest valid GPU inventory (a failed probe keeps the last known-good
        one), so a node whose first probe failed offers GPU work once a refresh finds it."""
        self._has_gpu = has_gpu

    @property
    def job_ids(self) -> list[str]:
        return list(self._assignments)

    # -- request -------------------------------------------------------------------------------

    def capacity(self) -> NodeJobCapacity:
        def refuse(reason: str) -> NodeJobCapacity:
            return NodeJobCapacity(
                accept=False, slots=0, kinds=[], memory_available_mb=0, reason=reason
            )

        view = self._admission()
        if view is None:
            return refuse("not assessed yet")
        if self._isolation != "appcontainer" and running_as_local_system():
            # The manager refuses to run anything unsandboxed as SYSTEM (ADR 0004), so jobs
            # accepted here would only fail.
            return refuse("isolation unavailable")
        if view.maintenance:
            return refuse("maintenance")
        if view.level in _NO_NEW_WORK_LEVELS:
            return refuse(f"level {view.level.value}")
        pressure = next((r for r in _PRESSURE if r in view.reasons), None)
        if pressure:
            return refuse(pressure)
        env = view.envelope
        kinds: list[WorkloadClass] = []
        if env.cpu_cap_percent > 0:
            kinds.append(WorkloadClass.CPU)
            if env.allow_memory_class:
                kinds.append(WorkloadClass.MEMORY)
            if env.allow_disk_class and "disk_pressure" not in view.reasons:
                kinds.append(WorkloadClass.DISK)
            if env.allow_gpu_class and self._has_gpu and "gpu_demand" not in view.reasons:
                kinds.append(WorkloadClass.GPU)
        slots = max(0, self._max_jobs - len(self._assignments))
        budget = view.memory_total_bytes * env.udcs_memory_budget_percent / 100.0
        memory_mb = int(max(0.0, budget - view.udcs_memory_bytes) // 2**20)
        if not kinds:
            return refuse("no workload class allowed")
        if slots == 0:
            return refuse("all job slots in use")
        offered = user_code_offered(self._isolation)
        return NodeJobCapacity(
            accept=True,
            slots=slots,
            kinds=kinds,
            memory_available_mb=memory_mb,
            user_code=offered,
            python=NODE_PYTHON if offered else None,
            platform=NODE_PLATFORM if offered else None,
            gang_network=bool(offered and self._network is not None and self._network.ready()),
        )

    def build_request(self) -> JobSyncRequest:
        snapshot = self._snapshot(WORKLOAD_PREFIX)
        now = self._clock()
        if self._network is not None:
            # Hand the snapshot to the firewall worker (no PowerShell here): rules of
            # released ranks go only once nothing is assigned and no process runs.
            try:
                self._network.process_pending(snapshot, set(self._assignments))
                for revoked, reason in self._network.take_revoked().items():
                    self._revoke_rank(revoked, reason)
            except Exception:  # never let firewall housekeeping stop the sync
                logger.exception("gang network housekeeping failed")
        reports: list[AgentJobReport] = []
        self._pending_cursor = {}
        known = {workload_id(uuid.UUID(j)) for j in self._assignments}
        for wid in snapshot:
            if wid not in known:  # left over from a lost assignment file: discard it
                WorkloadManager.queue_request(self.data_dir, "remove", workload_id=wid, purge=True)
        for job_id, entry in self._assignments.items():
            wid = workload_id(uuid.UUID(job_id))
            item = snapshot.get(wid)
            if item is not None and item.get("state") in ("completed", "failed"):
                self._release_gang(job_id, entry)  # the rank's process tree has ended
            if entry.get("package"):
                reports.append(self._package_report(job_id, entry, item, now))
                continue
            if item is None:
                waiting_for_checkpoint = "resume" in entry
                if (
                    not waiting_for_checkpoint
                    and self._wall() - float(entry.get("added_at", 0)) > READD_AFTER_SECONDS
                ):
                    self._queue_add(job_id, entry)  # the add request was lost; idempotent
                reports.append(
                    AgentJobReport(
                        job_id=uuid.UUID(job_id),
                        attempt=int(entry["attempt"]),
                        state=LocalJobState.WAITING,
                        units_done=0,
                        logs=self._note_lines(job_id),
                    )
                )
                continue
            reports.append(self._report(job_id, entry, item, now))
        reports = [self._with_gang_attempt(r) for r in reports]
        capacity = self.capacity()
        offer = "accepting" if capacity.accept else f"no new work: {capacity.reason}"
        if offer != self._last_offer:  # log changes only, not every sync
            logger.info("job offer: %s", offer)
            self._last_offer = offer
        for job_id, attempt in self._refused.items():
            reports.append(
                AgentJobReport(
                    job_id=uuid.UUID(job_id),
                    attempt=attempt,
                    state=LocalJobState.FAILED,
                    units_done=0,
                    error=(
                        "user code is not offered by this node "
                        "(disabled, or no verified AppContainer)"
                    ),
                )
            )
        return JobSyncRequest(protocol_version=PROTOCOL_VERSION, reports=reports, capacity=capacity)

    def _with_gang_attempt(self, report: AgentJobReport) -> AgentJobReport:
        """A gang rank's reports name the gang attempt it was started for (fencing)."""
        gang = self._assignments.get(str(report.job_id), {}).get("gang")
        if not gang:
            return report
        return report.model_copy(update={"gang_attempt": int(gang["gang_attempt"])})

    # -- gang network (M6c; see gang_network.py) ---------------------------------------------

    def _prepare_gang(self, job_id: str, entry: dict[str, Any]) -> None:
        if self._network is None:
            raise gang_network.GangNetworkError("gang networking is not available on this node")
        self._network.prepare(
            job_id,
            GangInfo.model_validate(entry["gang"]),
            workload_id(uuid.UUID(job_id)),
        )

    def _revoke_rank(self, job_id: str, reason: str) -> None:
        """The firewall worker found this rank's confinement broken and unregistered it:
        end the process through the manager's remove path and fail the attempt as an
        infrastructure failure (the controller may place it elsewhere)."""
        entry = self._assignments.get(job_id)
        if not entry or not entry.get("package") or entry.get("phase") in ("failed", "done"):
            return
        self._fail_package(
            job_id, entry, f"gang network revoked: {reason}", FailureKind.INFRASTRUCTURE
        )
        WorkloadManager.queue_request(
            self.data_dir, "remove", workload_id=workload_id(uuid.UUID(job_id))
        )

    def _release_gang(self, job_id: str, entry: dict[str, Any] | None) -> None:
        """Every end path of a package rank calls this; it is idempotent. The rules go
        only after the job is unassigned and its process is gone (process_pending)."""
        if self._network is None or not entry or not entry.get("gang") or not entry.get("package"):
            return
        try:
            self._network.release(job_id)
        except Exception:  # release never raises by contract; logged if it does
            logger.exception("job %s: releasing gang network access failed", job_id)

    def _report(
        self, job_id: str, entry: dict[str, Any], item: dict[str, Any], now: float
    ) -> AgentJobReport:
        state = LocalJobState(str(item["state"]))
        result: JobResult | None = None
        error: str | None = None
        if state == LocalJobState.COMPLETED:
            try:
                raw = item.get("result") or {}
                result = JobResult(units=int(raw["units"]), checksum=str(raw["checksum"]))
            except (KeyError, TypeError, ValueError, ValidationError):
                state, error = LocalJobState.FAILED, "completed without a valid result file"
        elif state == LocalJobState.FAILED:
            error = (
                f"workload failed {item.get('failures')} times on this node "
                f"(last exit code {item.get('last_exit_code')})"
            )
        cursor = self._log_cursor.get(job_id, float("-inf"))
        events = [(t, what) for t, what in item.get("events", []) if t > cursor]
        events = events[-MAX_LOG_LINES_PER_REPORT:]
        if events:
            self._pending_cursor[job_id] = events[-1][0]
        return AgentJobReport(
            job_id=uuid.UUID(job_id),
            attempt=int(entry["attempt"]),
            state=state,
            units_done=min(int(item.get("units_done", 0)), int(entry["spec"]["total_units"])),
            cpu_seconds=float(item.get("cpu_seconds", 0.0)),
            memory_bytes=int(item.get("memory_bytes", 0)),
            result=result,
            error=error,
            logs=[
                *self._note_lines(job_id),
                *(
                    JobLogLine(
                        age_seconds=min(86_400.0, max(0.0, now - t)), message=str(what)[:200]
                    )
                    for t, what in events
                ),
            ][-MAX_LOG_LINES_PER_REPORT:],
        )

    def _package_report(
        self, job_id: str, entry: dict[str, Any], item: dict[str, Any] | None, now: float
    ) -> AgentJobReport:
        phase = entry.get("phase", "staging")
        base: dict[str, Any] = {
            "job_id": uuid.UUID(job_id),
            "attempt": int(entry["attempt"]),
            "units_done": 0,
            "logs": self._note_lines(job_id),
        }
        if item is not None:
            base["cpu_seconds"] = float(item.get("cpu_seconds", 0.0))
            base["memory_bytes"] = int(item.get("memory_bytes", 0))
        if phase == "failed":
            result = entry.get("result")
            return AgentJobReport(
                **base,
                state=LocalJobState.FAILED,
                failure=FailureKind(entry.get("failure", "infrastructure")),
                error=str(entry.get("error", "package run failed"))[:300],
                package_result=PackageResult.model_validate(result) if result else None,
            )
        if phase == "done":
            return AgentJobReport(
                **base,
                state=LocalJobState.COMPLETED,
                package_result=PackageResult.model_validate(entry["result"]),
            )
        if phase == "staging":
            return AgentJobReport(**base, state=LocalJobState.STAGING)
        if item is None:  # ready, but the workload is gone (lost add request): re-add
            if self._wall() - float(entry.get("added_at", 0)) > READD_AFTER_SECONDS:
                self._queue_add(job_id, entry)
            return AgentJobReport(**base, state=LocalJobState.WAITING)
        state = LocalJobState(str(item["state"]))
        if state in (LocalJobState.COMPLETED, LocalJobState.FAILED):
            state = LocalJobState.UPLOADING  # finished locally; outputs not yet uploaded
        report = self._report(job_id, entry, item, now)
        return report.model_copy(
            update={"state": state, "units_done": 0, "result": None, "error": None}
        )

    def _note(self, job_id: str, message: str) -> None:
        self._notes.setdefault(job_id, []).append(message[:200])
        del self._notes[job_id][:-10]
        logger.info("job %s: %s", job_id, message)

    def _note_lines(self, job_id: str) -> list[JobLogLine]:
        # Sent until a response is applied (like the event cursor), then cleared.
        return [JobLogLine(age_seconds=0, message=m) for m in self._notes.get(job_id, [])]

    # -- response ------------------------------------------------------------------------------

    def apply(self, response: JobSyncResponse) -> None:
        self._log_cursor.update(self._pending_cursor)
        self._pending_cursor = {}
        self._notes = {}  # delivered with the request this response answers
        for job_id in [*response.cancel, *response.acknowledged]:
            self._refused.pop(str(job_id), None)
        # Removals first, so a job that was acknowledged and then reassigned in the same
        # response starts from a clean directory.
        for job_id in [*response.cancel, *response.acknowledged]:
            key = str(job_id)
            removed = self._assignments.pop(key, None)
            if removed is not None:
                self._release_gang(key, removed)
                self._save()
            self._log_cursor.pop(key, None)
            self._uploaded_units.pop(key, None)
            self._last_upload.pop(key, None)
            WorkloadManager.queue_request(
                self.data_dir, "remove", workload_id=workload_id(job_id), purge=True
            )
            self._stale_staging.add(key)  # deleted once the workload is gone (next sync)
            why = "cancelled by controller" if job_id in response.cancel else "done"
            logger.info("job %s %s", key, why)
        for assignment in response.assignments:
            key = str(assignment.job_id)
            if assignment.spec.package is not None and not user_code_offered(self._isolation):
                # Defence in depth: this node does not offer user code, so the controller
                # should never send it. If it does, refuse and run nothing.
                self._refused[key] = assignment.attempt
                logger.error("refused user-code job %s: user code is not offered here", key)
                continue
            entry = self._assignments.get(key)
            if entry is not None and (
                entry.get("package") or entry.get("gang") or assignment.gang is not None
            ):
                if int(entry["attempt"]) < assignment.attempt:
                    # Re-assigned after a lease loss: outputs are bound to the attempt, so
                    # the run starts again from staging (its checkpoint, if any, is kept
                    # centrally and restored). A gang rank always restarts: the new
                    # attempt has a new rendezvous.
                    WorkloadManager.queue_request(
                        self.data_dir,
                        "remove",
                        workload_id=workload_id(assignment.job_id),
                        purge=True,
                    )
                    if entry.get("package"):
                        self._stale_staging.add(key)
                    self._release_gang(key, entry)
                    entry = None
                    del self._assignments[key]
                else:
                    continue  # a repeated delivery of what we already hold
            if entry is not None:
                if int(entry["attempt"]) < assignment.attempt:
                    # Re-assigned to us after a lease loss: keep the local progress.
                    entry["attempt"] = assignment.attempt
                    self._save()
                continue
            entry = {
                "attempt": assignment.attempt,
                "spec": assignment.spec.model_dump(mode="json"),
                "added_at": self._wall(),
                "isolation": self._isolation,
            }
            if assignment.gang is not None:
                # v1: the rank starts as soon as it is ready; it blocks in its framework's
                # rendezvous until the other ranks connect (torch.distributed does).
                entry["gang"] = assignment.gang.model_dump(mode="json")
            if assignment.spec.package is not None:
                entry["package"] = assignment.spec.package
                entry["phase"] = "staging"  # nothing runs until every byte verified
                if assignment.checkpoint is not None:
                    entry["resume"] = assignment.checkpoint.model_dump(mode="json")
                self._assignments[key] = entry
                self._save()
                self._stale_staging.discard(key)
                logger.info("package job %s accepted (attempt %s)", key, assignment.attempt)
                continue
            if assignment.checkpoint is not None:
                # Resume elsewhere-made progress: fetch and verify before the workload exists.
                entry["resume"] = assignment.checkpoint.model_dump(mode="json")
            self._assignments[key] = entry
            self._save()  # persisted before the workload exists
            if "resume" not in entry:
                self._queue_add(key, entry)
            logger.info(
                "job %s accepted (%s, %s)", key, assignment.spec.kind.value, self._isolation
            )

    def _queue_add(self, job_id: str, entry: dict[str, Any]) -> None:
        spec = entry["spec"]
        gang = entry.get("gang")
        network = False
        if gang and entry.get("package"):
            try:
                self._prepare_gang(job_id, entry)
            except gang_network.GangNetworkError as exc:
                self._fail_package(
                    job_id, entry, f"gang network: {exc}", FailureKind.INFRASTRUCTURE
                )
                return
            network = True
        if entry.get("package"):
            run = entry["run"]
            limits = PackageRunLimits.model_validate(spec["limits"])
            WorkloadManager.queue_request(
                self.data_dir,
                "add",
                spec=WorkloadSpec(
                    id=workload_id(uuid.UUID(job_id)),
                    kind=spec["kind"],
                    total_units=1,
                    memory_mb=int(spec["memory_mb"]),
                    checkpointable=False,  # evicted runs are killed and restarted
                    isolation="appcontainer",  # never anything weaker for user code
                    package_root=run["root"],
                    entry=run["entry"],
                    args=list(run["args"]),
                    import_paths=list(run["import_paths"]),
                    read_only=list(run["read_only"]),
                    max_runtime_seconds=limits.max_runtime_seconds,
                    storage_bytes=package_runs.storage_budget(limits),
                    task_index=spec.get("task_index"),
                    task_count=spec.get("task_count"),
                    gang_network=network,
                    **_gang_fields(gang),
                ),
            )
            entry["added_at"] = self._wall()
            return
        WorkloadManager.queue_request(
            self.data_dir,
            "add",
            spec=WorkloadSpec(
                id=workload_id(uuid.UUID(job_id)),
                kind=spec["kind"],
                total_units=int(spec["total_units"]),
                memory_mb=int(spec["memory_mb"]),
                isolation=str(entry.get("isolation", "host")),
            ),
        )
        entry["added_at"] = self._wall()

    def sync_once(self, controller: JobController) -> JobSyncResponse:
        response = controller.sync_jobs(self.build_request())
        self.apply(response)
        self.clean_staging()
        self.resume_pending(controller)
        self.prepare_packages(controller)
        self.finish_packages(controller)
        self.upload_checkpoints(controller)
        return response

    # -- package runs (ADR 0003) ---------------------------------------------------------------

    @property
    def staging_in_progress(self) -> bool:
        return self._staging is not None

    def clean_staging(self) -> None:
        """Staging trees of jobs that are no longer ours. Deferred one sync after the
        workload's removal is queued, so the process tree is gone first."""
        for job_id in list(self._stale_staging):
            if self._staging is not None and self._staging.job_id == job_id:
                continue  # its thread may still be writing there
            if job_id in self._assignments:
                self._stale_staging.discard(job_id)
                continue
            if job_id in self._staging_removal_due:
                package_runs.remove_runs(self.data_dir, job_id)
                self._staging_removal_due.discard(job_id)
                self._stale_staging.discard(job_id)
            else:
                self._staging_removal_due.add(job_id)

    def _fail_package(
        self, job_id: str, entry: dict[str, Any], error: str, kind: FailureKind
    ) -> None:
        entry["phase"] = "failed"
        entry["error"] = error[:300]
        entry["failure"] = kind.value
        self._release_gang(job_id, entry)
        self._save()
        self._note(job_id, error)

    def prepare_packages(self, controller) -> None:
        """Fetch, verify and stage packages that were accepted. A transient problem
        leaves the job staging (retried next sync); anything else fails the attempt."""
        if not hasattr(controller, "package_closure"):
            return
        task = self._staging
        if task is not None:
            entry = self._assignments.get(task.job_id)
            if entry is None or int(entry["attempt"]) != task.attempt:
                task.cancel.set()  # no longer ours: its outcome is discarded
                if task.thread.is_alive():
                    return
                self._staging = None
                if entry is None:
                    self._stale_staging.add(task.job_id)
        if not any(
            e.get("package") and e.get("phase") == "staging" for e in self._assignments.values()
        ):
            return  # catalog-only syncs do no package work at all
        cache = NodeCache(self.data_dir)
        for job_id, entry in list(self._assignments.items()):
            if not entry.get("package") or entry.get("phase") != "staging":
                continue
            task = self._staging
            if task is None:
                task = self._staging = _Staging(
                    job_id,
                    int(entry["attempt"]),
                    functools.partial(
                        package_runs.prepare,
                        controller,
                        self.data_dir,
                        cache,
                        uuid.UUID(job_id),
                        int(entry["attempt"]),
                        entry["package"],
                        python=NODE_PYTHON,
                        platform=NODE_PLATFORM,
                    ),
                )
            elif task.job_id != job_id:
                continue
            task.thread.join(STAGING_WAIT_SECONDS)
            if task.thread.is_alive():
                return
            self._staging = None
            try:
                run = task.result()
            except package_runs.RetryLater as exc:
                logger.info("package job %s: staging delayed: %s", job_id, exc)
                continue
            except package_runs.RunFailed as exc:
                self._fail_package(job_id, entry, str(exc), exc.kind)
                continue
            if "resume" in entry:
                self._restore_package_checkpoint(controller, job_id, entry, run.root)
            entry["run"] = {
                "root": str(run.root),
                "entry": run.entry,
                "args": run.args,
                "import_paths": run.import_paths,
                "read_only": run.read_only,
            }
            entry["phase"] = "ready"
            self._save()
            self._queue_add(job_id, entry)
            if entry.get("phase") != "failed":  # gang network preparation may have failed it
                self._note(job_id, "package verified and staged")

    def _restore_package_checkpoint(self, controller, job_id: str, entry, root: Path) -> None:
        ref = entry.pop("resume")
        try:
            download = controller.get_checkpoint(uuid.UUID(job_id), int(entry["attempt"]))
            payload = base64.b64decode(download.payload_b64, validate=True)
        except (ControllerUnavailable, ProtocolError, binascii.Error, ValueError) as exc:
            self._note(job_id, f"package checkpoint unavailable ({str(exc)[:80]}); starting fresh")
            return
        digest = hashlib.sha256(payload).hexdigest()
        if (
            digest != download.sha256
            or digest != ref["sha256"]
            or download.version != ref["version"]
        ):
            self._note(job_id, "package checkpoint failed verification; starting fresh")
            return
        package_runs.install_checkpoint(root, payload)
        entry["ckpt_sha"] = digest
        self._note(job_id, f"restored package checkpoint v{ref['version']} into state/")

    def finish_packages(self, controller) -> None:
        """After a run's process tree is gone: collect, upload and record the result."""
        if not hasattr(controller, "put_outputs"):
            return
        snapshot = self._snapshot(WORKLOAD_PREFIX)
        for job_id, entry in list(self._assignments.items()):
            if not entry.get("package") or entry.get("phase") != "ready":
                continue
            item = snapshot.get(workload_id(uuid.UUID(job_id)))
            if item is None or item.get("state") not in ("completed", "failed"):
                continue
            root = Path(entry["run"]["root"])
            limits = PackageRunLimits.model_validate(entry["spec"]["limits"])
            for line in package_runs.log_tail(root):
                self._note(job_id, line)
            outcome = str(item.get("outcome") or "")
            exit_code = item.get("last_exit_code")
            if item["state"] == "failed":
                if outcome == "runtime_limit":
                    message = f"runtime limit exceeded ({limits.max_runtime_seconds} s)"
                    self._fail_package(job_id, entry, message, FailureKind.WORKLOAD)
                elif outcome == "storage_limit":
                    message = "storage limit exceeded (out/, state/, logs/, tmp/)"
                    self._fail_package(job_id, entry, message, FailureKind.WORKLOAD)
                else:
                    message = f"package could not run on this node ({outcome or 'failed'})"
                    self._fail_package(job_id, entry, message, FailureKind.INFRASTRUCTURE)
                continue
            try:
                result = package_runs.finish(
                    controller, uuid.UUID(job_id), root, int(entry["attempt"]), limits, exit_code
                )
            except package_runs.RetryLater as exc:
                logger.info("package job %s: upload delayed: %s", job_id, exc)
                continue
            except package_runs.RunFailed as exc:
                self._fail_package(job_id, entry, str(exc), exc.kind)
                continue
            entry["phase"] = "done"
            entry["result"] = result.model_dump(mode="json")
            self._save()
            self._note(job_id, f"exited with code {exit_code}; {result.files} outputs uploaded")

    # -- central checkpoints -------------------------------------------------------------------

    def _workdir(self, job_id: str) -> Path:
        return self.data_dir / "workloads" / workload_id(uuid.UUID(job_id))

    def resume_pending(self, controller: JobController) -> None:
        """Fetch, verify and install central checkpoints for resumed assignments. A network
        failure leaves the job waiting (retried next sync). A checkpoint that fails
        verification is never used: the job then starts from zero, and its log says why."""
        for job_id, entry in list(self._assignments.items()):
            ref = entry.get("resume")
            if ref is None or entry.get("package"):
                continue  # package checkpoints are restored after staging
            problem: str | None
            try:
                download = controller.get_checkpoint(uuid.UUID(job_id), int(entry["attempt"]))
            except ControllerUnavailable:
                continue  # try again next sync; the workload is not started yet
            except ProtocolError as exc:
                problem = f"central checkpoint unavailable ({exc})"
                payload = b""
            else:
                payload, problem = self._verify_download(download, ref, entry)
            workdir = self._workdir(job_id)
            if problem is None:
                workdir.mkdir(parents=True, exist_ok=True)
                for stale in ("status.json", "result.json", "control.json"):
                    (workdir / stale).unlink(missing_ok=True)
                tmp = workdir / "checkpoint.tmp"
                tmp.write_bytes(payload)
                os.replace(tmp, workdir / "checkpoint.json")
                self._uploaded_units[job_id] = int(ref["units_done"])
                self._note(
                    job_id,
                    f"resumed from central checkpoint v{ref['version']} "
                    f"at {ref['units_done']} units",
                )
            else:
                (workdir / "checkpoint.json").unlink(missing_ok=True)
                self._note(job_id, f"{problem}; starting from 0")
            del entry["resume"]
            self._save()
            self._queue_add(job_id, entry)

    @staticmethod
    def _verify_download(
        download: CheckpointDownload, ref: dict[str, Any], entry: dict[str, Any]
    ) -> tuple[bytes, str | None]:
        try:
            payload = base64.b64decode(download.payload_b64, validate=True)
        except (binascii.Error, ValueError):
            return b"", "central checkpoint is not valid base64"
        digest = hashlib.sha256(payload).hexdigest()
        if digest != download.sha256 or digest != ref["sha256"]:
            return b"", "central checkpoint failed its sha256 check"
        if download.version != ref["version"] or download.units_done != ref["units_done"]:
            return b"", "central checkpoint changed since assignment (stale reference)"
        problem = validate_catalog_checkpoint(
            payload,
            units_done=int(ref["units_done"]),
            total_units=int(entry["spec"]["total_units"]),
        )
        return payload, problem

    def upload_checkpoints(self, controller: JobController) -> None:
        """Send each running job's newest local checkpoint when its progress has advanced.
        `version` is units_done, so it is monotonic per attempt and survives agent
        restarts; a retried upload is idempotent on the controller."""
        now = self._clock()
        for job_id, entry in self._assignments.items():
            if "resume" in entry:
                continue
            if now - self._last_upload.get(job_id, float("-inf")) < self._upload_every:
                continue
            if entry.get("package"):
                if self._upload_package_checkpoint(controller, job_id, entry) is False:
                    return
                self._last_upload[job_id] = now
                continue
            try:
                payload = (self._workdir(job_id) / "checkpoint.json").read_bytes()
                units = int(json.loads(payload)["units_done"])
            except (FileNotFoundError, ValueError, KeyError, TypeError, OSError):
                continue  # nothing checkpointed yet (or mid-write; read again next time)
            if units <= self._uploaded_units.get(job_id, 0) or len(payload) > MAX_CHECKPOINT_BYTES:
                continue
            upload = CheckpointUpload(
                attempt=int(entry["attempt"]),
                version=units,
                units_done=units,
                sha256=hashlib.sha256(payload).hexdigest(),
                payload_b64=base64.b64encode(payload).decode("ascii"),
            )
            try:
                controller.put_checkpoint(uuid.UUID(job_id), upload)
            except ControllerUnavailable:
                return  # the controller is gone; the heartbeat loop backs off
            except ProtocolError as exc:
                logger.warning("checkpoint upload for job %s rejected: %s", job_id, exc)
                self._uploaded_units[job_id] = units  # do not resend the same state
                continue
            self._uploaded_units[job_id] = units
            self._last_upload[job_id] = now

    def _upload_package_checkpoint(self, controller, job_id: str, entry) -> bool | None:
        """A package's own state/checkpoint.bin (opaque, at most 1 MiB), uploaded when its
        content changes. False if the controller is unreachable."""
        if entry.get("phase") != "ready" or "run" not in entry:
            return None
        path = package_runs.checkpoint_path(Path(entry["run"]["root"]))
        try:
            if (
                is_reparse(path.parent)  # the package can replace its own state/
                or is_reparse(path)
                or not path.is_file()
                or path.stat().st_size > MAX_CHECKPOINT_BYTES
            ):
                return None
            payload = path.read_bytes()
        except OSError:
            return None
        if not payload or len(payload) > MAX_CHECKPOINT_BYTES:
            return None
        digest = hashlib.sha256(payload).hexdigest()
        if digest == entry.get("ckpt_sha"):
            return None
        version = int(entry.get("ckpt_version", 0)) + 1
        upload = CheckpointUpload(
            attempt=int(entry["attempt"]),
            version=version,
            units_done=0,
            sha256=digest,
            payload_b64=base64.b64encode(payload).decode("ascii"),
        )
        try:
            controller.put_checkpoint(uuid.UUID(job_id), upload)
        except ControllerUnavailable:
            return False
        except ProtocolError as exc:
            logger.warning("package checkpoint for job %s rejected: %s", job_id, exc)
        entry["ckpt_sha"], entry["ckpt_version"] = digest, version
        self._save()
        return None
