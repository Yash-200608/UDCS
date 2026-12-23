"""Gang ranks on the agent (ADR 0005 section 2, M6b): the wire contract, the rank's
environment and the gang attempt in reports. The network hooks became the M6c `network`
object (see test_gang_network_lifecycle.py): only package ranks use it."""

from __future__ import annotations

import json
import uuid

import pytest
from pydantic import ValidationError

import udcs_agent.jobs as agent_jobs
from udcs_agent.governor.engine import AdmissionView
from udcs_agent.jobs import JobSync, workload_id
from udcs_agent.workloads.manager import WorkloadSpec
from udcs_shared.jobs import (
    AgentJobReport,
    GangInfo,
    JobAssignment,
    JobSpec,
    JobSyncResponse,
    LocalJobState,
    PackageRunLimits,
)
from udcs_shared.protection import ProtectionLevel, ProtectionPolicy, WorkloadClass

POLICY = ProtectionPolicy()
GROUP = uuid.UUID("00000000-0000-4000-8000-0000000000aa")


def _gang(rank=1, attempt=3, world=2):
    return GangInfo(
        group_id=GROUP,
        gang_attempt=attempt,
        rank=rank,
        world_size=world,
        master_addr="10.1.2.3",
        master_port=29500,
        my_port=29501,
        peers=["10.1.2.3", "10.1.2.4"][:world] + ["10.1.2.9"] * (world - 2),
    )


# -- the wire ------------------------------------------------------------------------------


def test_assignments_without_a_gang_serialize_exactly_as_before():
    plain = JobAssignment(job_id=uuid.uuid4(), attempt=1, spec=JobSpec(kind="cpu", total_units=5))
    assert "gang" not in plain.model_dump(mode="json")
    assert "gang" not in plain.model_dump_json()
    old = {
        "job_id": "00000000-0000-4000-8000-000000000001",
        "attempt": 1,
        "spec": {"kind": "cpu", "total_units": 5, "memory_mb": 256},
    }
    assert JobAssignment.model_validate(old).gang is None


def test_a_gang_assignment_round_trips():
    spec = JobSpec(kind="cpu", total_units=1, task_index=1, task_count=2)
    sent = JobAssignment(job_id=uuid.uuid4(), attempt=2, spec=spec, gang=_gang())
    received = JobAssignment.model_validate_json(sent.model_dump_json())
    assert received.gang == _gang() and received.gang.peers == ["10.1.2.3", "10.1.2.4"]


@pytest.mark.parametrize(
    "field", [{"master_addr": "evil.example"}, {"peers": ["10.0.0.1", "10.0.0.2:80"]}]
)
def test_rendezvous_addresses_must_be_ips(field):
    data = {**_gang().model_dump(mode="json"), **field}
    with pytest.raises(ValidationError):
        GangInfo.model_validate(data)


def test_reports_carry_gang_attempt_only_for_gang_ranks():
    plain = AgentJobReport(
        job_id=uuid.uuid4(), attempt=1, state=LocalJobState.RUNNING, units_done=0
    )
    assert "gang_attempt" not in plain.model_dump(mode="json")
    rank = plain.model_copy(update={"gang_attempt": 4})
    assert rank.model_dump(mode="json")["gang_attempt"] == 4


# -- the rank's environment ----------------------------------------------------------------


def test_a_gang_rank_sees_the_torch_distributed_variables():
    spec = WorkloadSpec(
        id="job-a",
        kind="cpu",
        task_index=1,
        task_count=2,
        gang_rank=1,
        gang_world_size=2,
        gang_master_addr="10.1.2.3",
        gang_master_port=29500,
        gang_port=29501,
        gang_attempt=3,
    )
    assert spec.task_env() == {
        "UDCS_TASK_INDEX": "1",
        "UDCS_TASK_COUNT": "2",
        "MASTER_ADDR": "10.1.2.3",
        "MASTER_PORT": "29500",
        "RANK": "1",
        "WORLD_SIZE": "2",
        "LOCAL_RANK": "0",
        "UDCS_GANG_PORT": "29501",
        "UDCS_GANG_ATTEMPT": "3",
    }


def test_no_gang_variables_without_a_complete_rendezvous():
    partial = WorkloadSpec(id="job-a", kind="cpu", gang_rank=0, gang_world_size=2)
    assert "MASTER_ADDR" not in partial.task_env()
    with pytest.raises(ValueError):
        WorkloadSpec(id="job-a", kind="cpu", gang_master_addr="host; rm -rf /")


def test_a_registry_written_before_m6b_still_loads():
    spec = WorkloadSpec(**{"id": "job-a", "kind": "cpu", "task_index": 0, "task_count": 3})
    assert spec.gang_rank is None and spec.task_env() == {
        "UDCS_TASK_INDEX": "0",
        "UDCS_TASK_COUNT": "3",
    }


# -- JobSync -------------------------------------------------------------------------------


def _sync(tmp_path, snapshot, network=None):
    view = AdmissionView(
        level=ProtectionLevel.OPEN,
        reasons=frozenset(),
        maintenance=False,
        envelope=POLICY.envelopes[ProtectionLevel.OPEN],
        memory_total_bytes=16 * 2**30,
        udcs_memory_bytes=0,
    )
    return JobSync(
        tmp_path,
        snapshot=lambda prefix: {k: v for k, v in snapshot.items() if k.startswith(prefix)},
        admission=lambda: view,
        has_gpu=False,
        isolation="appcontainer",
        network=network,
    )


def _response(assignments=(), cancel=(), acknowledged=()):
    return JobSyncResponse(
        assignments=list(assignments),
        cancel=list(cancel),
        acknowledged=list(acknowledged),
        lease_seconds=60,
    )


def _requests(tmp_path):
    folder = tmp_path / "workloads" / "requests"
    return [json.loads(p.read_text()) for p in sorted(folder.glob("*.json"), key=lambda p: p.name)]


class _Spy(list):
    """Records the calls JobSync makes on its `network` object."""

    def ready(self):
        return False

    def prepare(self, job_id, gang, workload_id):
        self.append(("prepare", job_id, gang.rank))
        if getattr(self, "refuse", None):
            raise self.refuse

    def release(self, job_id):
        self.append(("release", job_id))

    def process_pending(self, snapshot, held):
        pass

    def take_revoked(self):
        return {}


@pytest.fixture
def hooks():
    return _Spy()


def _catalog_rank(job_id=None, attempt=1, gang_attempt=3):
    return JobAssignment(
        job_id=job_id or uuid.uuid4(),
        attempt=attempt,
        spec=JobSpec(kind=WorkloadClass.CPU, total_units=10, task_index=1, task_count=2),
        gang=_gang(attempt=gang_attempt),
    )


def test_a_rank_starts_at_once_with_its_network_prepared_and_reports_its_gang_attempt(
    tmp_path, hooks
):
    sync = _sync(tmp_path, {}, hooks)
    rank = _catalog_rank()
    sync.apply(_response([rank]))
    assert hooks == []  # catalog ranks never touch the network (M6c: package ranks only)
    [add] = _requests(tmp_path)
    assert add["action"] == "add" and add["spec"]["id"] == workload_id(rank.job_id)
    [report] = sync.build_request().reports
    assert report.gang_attempt == 3 and report.attempt == 1

    sync.apply(_response([rank]))  # delivered again until reported: nothing new happens
    assert len(_requests(tmp_path)) == 1 and hooks == []


def test_catalog_ranks_never_use_the_network_on_any_end_path(tmp_path, hooks):
    snapshot: dict = {}
    sync = _sync(tmp_path, snapshot, hooks)
    ended, cancelled = _catalog_rank(), _catalog_rank()
    sync.apply(_response([ended, cancelled]))
    hooks.clear()
    # the run ended locally: released as soon as the agent sees it, before any ack
    snapshot[workload_id(ended.job_id)] = {"state": "completed", "units_done": 10}
    sync.build_request()
    sync.build_request()
    sync.apply(_response(acknowledged=[ended.job_id], cancel=[cancelled.job_id]))
    assert hooks == []


def test_a_newer_gang_attempt_restarts_the_rank(tmp_path, hooks):
    sync = _sync(tmp_path, {}, hooks)
    job_id = uuid.uuid4()
    sync.apply(_response([_catalog_rank(job_id, attempt=1, gang_attempt=1)]))
    sync.apply(_response([_catalog_rank(job_id, attempt=2, gang_attempt=2)]))
    actions = [(r["action"], r.get("id") or r["spec"]["id"]) for r in _requests(tmp_path)]
    wid = workload_id(job_id)
    assert actions == [("add", wid), ("remove", wid), ("add", wid)]  # no progress carried over
    assert hooks == []
    [report] = sync.build_request().reports
    assert report.attempt == 2 and report.gang_attempt == 2


def test_a_package_rank_gets_its_rendezvous_in_the_workload_spec(tmp_path, hooks):
    sync = _sync(tmp_path, {}, hooks)
    job_id = str(uuid.uuid4())
    limits = PackageRunLimits(
        max_runtime_seconds=60,
        max_output_bytes=1000,
        max_output_files=10,
        max_output_entries=10,
        max_output_depth=4,
    )
    entry = {
        "attempt": 2,
        "spec": JobSpec(
            kind="cpu", total_units=1, package="a" * 64, limits=limits, task_index=1, task_count=2
        ).model_dump(mode="json"),
        "package": "a" * 64,
        "phase": "ready",
        "gang": _gang().model_dump(mode="json"),
        "run": {
            "root": str(tmp_path / "run"),
            "entry": "main.py",
            "args": [],
            "import_paths": [],
            "read_only": [],
        },
    }
    sync._assignments[job_id] = entry  # as prepare_packages leaves it, ready to start
    sync._queue_add(job_id, entry)
    [add] = _requests(tmp_path)
    env = WorkloadSpec(**add["spec"]).task_env()
    assert env["MASTER_ADDR"] == "10.1.2.3" and env["MASTER_PORT"] == "29500"
    assert env["RANK"] == "1" and env["WORLD_SIZE"] == "2" and env["LOCAL_RANK"] == "0"
    assert env["UDCS_GANG_PORT"] == "29501" and env["UDCS_GANG_ATTEMPT"] == "3"
    assert env["UDCS_TASK_INDEX"] == "1"
    assert hooks == [("prepare", job_id, 1)]


def test_a_failed_network_setup_fails_a_package_rank_as_infrastructure(tmp_path, hooks):
    hooks.refuse = agent_jobs.gang_network.GangNetworkError("firewall rule refused")
    sync = _sync(tmp_path, {}, hooks)
    job_id = str(uuid.uuid4())
    entry = {
        "attempt": 1,
        "spec": {"kind": "cpu", "total_units": 1, "memory_mb": 256},
        "package": "a" * 64,
        "phase": "ready",
        "gang": _gang().model_dump(mode="json"),
        "run": {"root": "x", "entry": "m.py", "args": [], "import_paths": [], "read_only": []},
    }
    sync._assignments[job_id] = entry
    sync._queue_add(job_id, entry)
    assert entry["phase"] == "failed" and entry["failure"] == "infrastructure"
    assert not (tmp_path / "workloads" / "requests").exists()  # nothing started
