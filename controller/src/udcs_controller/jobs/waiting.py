"""Why a GPU job has not started, or is on hold.

Two audiences. A researcher gets fixed text that depends only on their own job's state:
no node is read, so it cannot reveal who is at a PC or how loaded one is, whatever the
size of the pool (threat T54; portal honesty rules H1 and H2). Whoever manages jobs can
already read node telemetry, and gets the causes the nodes' last heartbeats show,
labelled as possible: a heartbeat is a sample, not the reason the node acted. Neither
text names a person or a PC. Nothing here takes part in scheduling.
"""

from __future__ import annotations

from collections import Counter
from datetime import datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from udcs_controller.config import Settings
from udcs_controller.jobs.models import Job
from udcs_controller.jobs.service import memory_need
from udcs_controller.nodes.models import Node
from udcs_controller.nodes.schemas import Connectivity
from udcs_controller.nodes.service import (
    connectivity,
    protection_policy,
    user_code_unfit,
)
from udcs_shared.agent_api import NodeAdminState
from udcs_shared.jobs import JobState, LocalJobState, WorkloadClass
from udcs_shared.protection import ProtectionLevel, ProtectionPolicy
from udcs_shared.telemetry import TelemetrySnapshot

_HELD = (LocalJobState.WAITING, LocalJobState.PAUSED)

QUEUED_FOR_ALL = (
    "Graphics work starts only when a lab machine's safety rules allow it and it has room. "
    "Possible causes of the wait include those rules, the memory UDCS may use, other queued "
    "work, or no suitable machine reporting. UDCS does not say which."
)
HELD_FOR_ALL = (
    "Possible causes of the hold include the lab machine's safety rules or other demands on "
    "its graphics card. UDCS does not report which one applied to your job."
)


def _level_cause(t: TelemetrySnapshot, policy: ProtectionPolicy) -> str | None:
    status = t.protection
    if status is None or policy.envelopes[status.level].allow_gpu_class:
        return None
    if status.level == ProtectionLevel.MAINTENANCE:
        return "maintenance"
    if {"memory_pressure", "paging"} & set(status.reasons):
        return "memory pressure"
    if "cpu_pressure" in status.reasons:
        return "processor load"
    return "safety rules that do not allow graphics work"


def _gpu_cause(t: TelemetrySnapshot, policy: ProtectionPolicy) -> str | None:
    """The agent's own reading (governor/signals.py): the adapters UDCS uses, else all."""
    gpus = t.usage.gpus if t.usage else []
    mine = [g for g in gpus if g.utilization_percent.udcs > 0 or g.dedicated_memory_bytes.udcs > 0]
    other = max((g.utilization_percent.non_udcs for g in mine or gpus), default=0.0)
    if other <= policy.other_gpu_busy_percent:
        return None
    return "other demand on the graphics card"


def _memory_cause(t: TelemetrySnapshot, policy: ProtectionPolicy, job: Job) -> str | None:
    if t.protection is None:
        return None
    share = policy.envelopes[t.protection.level].udcs_memory_budget_percent
    used = t.usage.memory_bytes.udcs if t.usage else 0.0
    if (t.memory_total_bytes * share / 100 - used) // 2**20 >= memory_need(job):
        return None
    return "too little of the memory UDCS may use is left for the job"  # not of free memory


def _reading(node: Node) -> TelemetrySnapshot | None:
    try:
        return TelemetrySnapshot.model_validate(node.latest_telemetry)
    except ValueError:
        return None


def _fresh(node: Node, *, settings: Settings, now: datetime) -> bool:
    return connectivity(node, now=now, settings=settings) == Connectivity.ONLINE


def explain(
    db: Session, job: Job, *, settings: Settings, now: datetime, detailed: bool
) -> str | None:
    if job.kind != WorkloadClass.GPU:
        return None
    held = job.state in (JobState.ASSIGNED, JobState.RUNNING) and job.local_state in _HELD
    if job.state != JobState.QUEUED and not held:
        return None
    if not detailed:
        return HELD_FOR_ALL if held else QUEUED_FOR_ALL
    policy = protection_policy(settings)

    if held:
        node = db.get(Node, job.node_id) if job.node_id else None
        if node is None or not _fresh(node, settings=settings, now=now):
            return "On hold, and its lab machine has not reported recently."
        t = _reading(node)
        cause = t and (_level_cause(t, policy) or _gpu_cause(t, policy))
        if not cause:
            return None
        return f"Possible cause of the hold, from the machine's last heartbeat: {cause}."

    causes: Counter[str] = Counter()
    for node in db.scalars(select(Node).where(Node.admin_state == NodeAdminState.ACTIVE)):
        if not _fresh(node, settings=settings, now=now):
            continue
        if node.inventory is None:
            return None  # incomplete: it might have a graphics card
        if node.inventory.gpu_count == 0:
            continue
        if job.package_digest is not None and user_code_unfit(node, settings):
            continue
        t = _reading(node)
        if t is None or t.protection is None:
            return None  # incomplete: it might be able to take the job
        cause = _level_cause(t, policy) or _memory_cause(t, policy, job)
        if not cause:
            return None  # this one could take it: it may start at its next sync
        causes[cause] += 1
    if not causes:
        return "No active machine that can run it has reported recently."
    listed = "; ".join(f"{cause} ({count})" for cause, count in causes.most_common())
    return f"Possible causes of the wait, from the machines' last heartbeats: {listed}."
