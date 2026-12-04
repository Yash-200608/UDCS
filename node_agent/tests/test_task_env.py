"""Task arrays (ADR 0005): how the array position reaches the workload and the wire."""

from __future__ import annotations

from udcs_agent.workloads.manager import WorkloadSpec
from udcs_shared.jobs import JobAssignment, JobSpec


def test_task_env_is_empty_for_ordinary_jobs():
    assert WorkloadSpec(id="job-a", kind="cpu").task_env() == {}
    assert WorkloadSpec(id="job-a", kind="cpu", task_index=2).task_env() == {}  # count missing


def test_task_env_carries_integers_only():
    spec = WorkloadSpec(id="job-a", kind="cpu", task_index=0, task_count=12)
    assert spec.task_env() == {"UDCS_TASK_INDEX": "0", "UDCS_TASK_COUNT": "12"}


def test_a_spec_from_an_older_registry_still_loads():
    # registry.json written before M6a has neither field
    spec = WorkloadSpec(**{"id": "job-a", "kind": "cpu", "total_units": 5})
    assert spec.task_index is None and spec.task_count is None


def test_the_wire_spec_omits_task_fields_for_ordinary_jobs():
    plain = JobSpec(kind="cpu", total_units=5)
    assert "task_index" not in plain.model_dump(mode="json")
    assert "task_count" not in plain.model_dump_json()
    task = JobSpec(kind="cpu", total_units=5, task_index=4, task_count=10)
    assert task.model_dump(mode="json")["task_index"] == 4
    # An assignment from an older controller (no task keys) still parses.
    old = {
        "job_id": "00000000-0000-4000-8000-000000000001",
        "attempt": 1,
        "spec": {"kind": "cpu", "total_units": 5, "memory_mb": 256},
    }
    assert JobAssignment.model_validate(old).spec.task_index is None
