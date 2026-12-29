"""Why a GPU job has not started, or is held: from what the nodes last reported."""

from __future__ import annotations

import re
from types import SimpleNamespace

import pytest
from sqlalchemy import select

from udcs_controller.auth.permissions import Permission, Role, has_permission
from udcs_controller.jobs import waiting
from udcs_controller.nodes.models import Node
from udcs_shared.agent_api import PROTOCOL_VERSION, NodeAdminState
from udcs_shared.jobs import JobState, LocalJobState

API = "/api/v1"
GIB = 2**30


def _protection(level: str, *reasons: str) -> dict:
    return {
        "level": level,
        "level_since_seconds": 30.0,
        "policy_version": 1,
        "reasons": list(reasons),
    }


def _usage(gpu_other: float, gpu_udcs: float = 0.0, udcs_bytes: int = 0) -> dict:
    split = lambda total, udcs: {"total": total, "udcs": udcs, "non_udcs": total - udcs}  # noqa: E731
    return {
        "cpu_percent": split(10.0, 0.0),
        "memory_bytes": split(float(max(8 * GIB, udcs_bytes)), float(udcs_bytes)),
        "gpus": [
            {
                "adapter": "a",
                "utilization_percent": split(gpu_other + gpu_udcs, gpu_udcs),
                "dedicated_memory_bytes": split(float(GIB), 0.0),
            }
        ],
    }


@pytest.fixture
def report(enroll, heartbeat, telemetry_factory):
    """Enroll a node and have it report this state; returns its headers."""
    node: dict = {}

    def _report(level="open", *reasons, gpu_other=0.0, state="no_user", again=False, **extra):
        if not again:
            _, node["headers"], node["inventory"] = enroll()
        telemetry = telemetry_factory(
            interactive_state=state,
            protection=_protection(level, *reasons),
            usage=_usage(gpu_other, **extra),
        )
        assert heartbeat(node["headers"], node["inventory"], telemetry).status_code == 200
        return node["headers"]

    return _report


@pytest.fixture
def gpu_job(client, student_headers):
    def _submit(memory_mb=4096):
        response = client.post(
            f"{API}/jobs",
            headers=student_headers,
            json={"kind": "gpu", "total_units": 10, "memory_mb": memory_mb},
        )
        assert response.status_code == 201, response.text
        return response.json()["id"]

    return _submit


@pytest.fixture
def why(client, admin_headers):
    """What someone who manages jobs is told."""

    def _why(job_id, headers=None):
        response = client.get(f"{API}/jobs/{job_id}", headers=headers or admin_headers)
        return response.json()["waiting"]

    return _why


BANNED = re.compile(r"\bstudents?\b|someone|user returned|resumes? in\b|%|\bin use\b", re.I)


@pytest.mark.parametrize(
    ("node", "expected"),
    [
        (("shared", "user_active"), "safety rules that do not allow graphics work"),
        (("constrained", "cpu_pressure"), "processor load"),
        (("constrained", "memory_pressure", "paging"), "memory pressure"),
        (("constrained",), "safety rules that do not allow graphics work"),
        (("maintenance", "maintenance"), "maintenance"),
        (("protected", "presentation"), "safety rules that do not allow graphics work"),
    ],
)
def test_a_manager_sees_possible_causes_without_a_person(report, gpu_job, why, node, expected):
    report(*node, state="active")
    reason = why(gpu_job())
    assert reason.startswith("Possible causes") and f"{expected} (1)" in reason, reason
    assert not BANNED.search(reason), reason


@pytest.mark.parametrize("machines", [0, 1, 6])
def test_a_researcher_is_told_the_same_whatever_the_machines_report(
    student_headers, report, gpu_job, why, machines
):
    """No node is read for a researcher: nothing to infer from, in a pool of any size."""
    job_id = gpu_job()
    before = why(job_id, student_headers)
    for _ in range(machines):
        report("shared", "user_active", state="active", gpu_other=80.0)
    assert why(job_id, student_headers) == before == waiting.QUEUED_FOR_ALL
    assert not BANNED.search(before) and "Possible causes" in before


def test_stale_data_is_not_reported_as_a_cause(report, gpu_job, why, clock):
    report("shared", "user_active", state="active")
    job_id = gpu_job()
    clock.advance(seconds=600)
    assert why(job_id) == "No active machine that can run it has reported recently."


def test_a_machine_in_maintenance_is_not_said_to_be_silent(report, gpu_job, why, app):
    """It reports; it is only not active, so "no machine has reported" would be false."""
    report("open")
    with app.state.sessionmaker() as db:
        db.scalars(select(Node)).one().admin_state = NodeAdminState.MAINTENANCE
        db.commit()
    assert why(gpu_job()) == "No active machine that can run it has reported recently."


def test_a_reporting_machine_without_an_inventory_gives_no_cause(report, gpu_job, why, app):
    """Whether it has a graphics card is not known, so nothing can be said about it."""
    report("shared", "user_active", state="active")
    with app.state.sessionmaker() as db:
        db.delete(db.scalars(select(Node)).one().inventory)
        db.commit()
    assert why(gpu_job()) is None


@pytest.mark.parametrize("broken", [{"protection": None}, {"not": "telemetry"}, None])
def test_incomplete_data_gives_no_cause(report, gpu_job, why, app, broken):
    report("shared", "user_active", state="active")
    with app.state.sessionmaker() as db:
        node = db.scalars(select(Node)).one()
        if broken and "protection" in broken:
            node.latest_telemetry = {**node.latest_telemetry, **broken}
        else:
            node.latest_telemetry = broken
        db.commit()
    assert why(gpu_job()) is None


def test_a_spent_memory_budget_is_a_possible_cause(report, gpu_job, why):
    """The machine itself reports 20 GB free: only the share UDCS may use is spent."""
    report("away", udcs_bytes=16 * GIB - 2**25)  # 32 MB left of the 50 % budget
    reason = why(gpu_job())
    assert "too little of the memory UDCS may use is left for the job (1)" in reason
    assert "free memory" not in reason


def test_one_machine_that_could_take_it_means_no_cause(report, gpu_job, why):
    report("shared", "user_active", state="active")
    report("open")
    assert why(gpu_job()) is None


def _sync(client, headers, reports=(), *, accept=True):
    capacity = {"accept": accept, "slots": 1, "kinds": ["gpu"], "memory_available_mb": 8192}
    response = client.post(
        f"{API}/agent/jobs/sync",
        headers=headers,
        json={
            "protocol_version": PROTOCOL_VERSION,
            "reports": list(reports),
            "capacity": capacity,
        },
    )
    assert response.status_code == 200, response.text
    return response.json()


@pytest.mark.parametrize("local_state", ["waiting", "paused"])
def test_a_job_on_hold(client, student_headers, report, gpu_job, why, clock, local_state):
    headers = report("open", gpu_other=31.4)
    job_id = gpu_job()
    assert why(job_id) is None, "a queued job is offered to it"
    [assignment] = _sync(client, headers)["assignments"]
    assert why(job_id) is None and why(job_id, student_headers) is None, "assigned is not held"
    held = {
        "job_id": job_id,
        "attempt": assignment["attempt"],
        "state": local_state,
        "units_done": 0,
    }
    _sync(client, headers, [held], accept=False)
    assert why(job_id, student_headers) == waiting.HELD_FOR_ALL
    assert why(job_id) == (
        "Possible cause of the hold, from the machine's last heartbeat: "
        "other demand on the graphics card."
    )
    report("open", gpu_other=2.0, again=True)
    assert why(job_id) is None
    assert why(job_id, student_headers) == waiting.HELD_FOR_ALL, "unchanged by the node"
    clock.advance(seconds=60)
    assert "has not reported recently" in why(job_id)


def test_a_cpu_job_and_a_job_list_carry_no_cause(client, admin_headers, report, gpu_job, why):
    report("shared", "user_active", state="active")
    job = client.post(
        f"{API}/jobs", headers=admin_headers, json={"kind": "cpu", "total_units": 1}
    ).json()
    assert why(job["id"]) is None
    gpu_job()
    listed = client.get(f"{API}/jobs", headers=admin_headers).json()
    assert all(j["waiting"] is None for j in listed)


def test_only_those_who_may_read_nodes_get_the_causes(make_user, login, report, gpu_job, why):
    report("shared", "user_active", state="active")
    for role in Role:
        make_user(f"u-{role.value}", role)
        manager = has_permission(role, Permission.MANAGE_JOBS)
        if manager:  # the causes come from telemetry that VIEW_NODES guards
            assert has_permission(role, Permission.VIEW_NODES)
            assert "last heartbeats" in why(gpu_job(), login(f"u-{role.value}"))


@pytest.mark.parametrize("role", [Role.STUDENT, Role.RESEARCHER])
def test_no_other_answer_tells_an_ordinary_user_more(client, make_user, login, report, role):
    report("shared", "user_active", state="active", gpu_other=80.0)
    make_user("owner", role)
    make_user("other", role)
    owner, other = login("owner"), login("other")
    created = client.post(f"{API}/jobs", headers=owner, json={"kind": "gpu", "total_units": 1})
    url = f"{API}/jobs/{created.json()['id']}"
    assert created.json()["waiting"] is None
    assert client.get(url, headers=owner).json()["waiting"] == waiting.QUEUED_FOR_ALL
    assert client.get(url, headers=other).status_code == 404
    assert client.get(f"{API}/jobs", headers=owner).json()[0]["waiting"] is None
    assert client.post(f"{url}/cancel", headers=owner).json()["waiting"] is None
    assert client.get(url, headers=owner).json()["waiting"] is None, "a cancelled job"


@pytest.mark.parametrize("state", list(JobState))
@pytest.mark.parametrize("local", [None, *LocalJobState])
def test_the_text_for_everyone_fits_the_state_and_reads_nothing(state, local):
    """No database and no settings are given: using either would raise."""
    job = SimpleNamespace(kind="gpu", state=state, local_state=local)
    text = waiting.explain(None, job, settings=None, now=None, detailed=False)
    if state == JobState.QUEUED:
        assert text == waiting.QUEUED_FOR_ALL
    elif state in (JobState.ASSIGNED, JobState.RUNNING) and local in ("waiting", "paused"):
        assert text == waiting.HELD_FOR_ALL
    else:
        assert text is None
