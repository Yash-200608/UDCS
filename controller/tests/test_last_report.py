"""G4: Job.last_report_at is controller bookkeeping for the assigned node's report.

It moves only when a report is applied for the current node and attempt. Fenced and stale
reports leave it alone, and a requeue clears it.
"""

from __future__ import annotations

import pytest

from udcs_shared.agent_api import PROTOCOL_VERSION
from udcs_shared.jobs import expected_checksum

API = "/api/v1"
LEASE = 120  # Settings default job_lease_seconds


def _sync(client, headers, reports=(), *, slots=2, accept=True):
    response = client.post(
        f"{API}/agent/jobs/sync",
        headers=headers,
        json={
            "protocol_version": PROTOCOL_VERSION,
            "reports": list(reports),
            "capacity": {
                "accept": accept,
                "slots": slots,
                "kinds": ["cpu"],
                "memory_available_mb": 8192,
            },
        },
    )
    assert response.status_code == 200, response.text
    return response.json()


def _report(assignment, state, units=0, **extra):
    return {
        "job_id": assignment["job_id"],
        "attempt": assignment["attempt"],
        "state": state,
        "units_done": units,
        **extra,
    }


def _result(units):
    return {"units": units, "checksum": str(expected_checksum(units))}


def _job(client, headers, job_id):
    return client.get(f"{API}/jobs/{job_id}", headers=headers).json()


@pytest.fixture
def submit(client):
    def _submit(headers, units=10):
        response = client.post(
            f"{API}/jobs", headers=headers, json={"kind": "cpu", "total_units": units}
        )
        assert response.status_code == 201, response.text
        return response.json()

    return _submit


@pytest.fixture
def node(enroll):
    return enroll()[1]


def test_queued_job_has_null_last_report_at(client, student_headers, submit):
    job = submit(student_headers)
    assert job["last_report_at"] is None
    assert _job(client, student_headers, job["id"])["last_report_at"] is None


def test_assignment_alone_does_not_set_last_report_at(client, student_headers, node, submit, clock):
    job = submit(student_headers)
    _sync(client, node)  # assigned, nothing reported yet
    assert _job(client, student_headers, job["id"])["last_report_at"] is None


def test_last_report_at_set_on_assigned_node_report(client, student_headers, node, submit, clock):
    job = submit(student_headers)
    [assignment] = _sync(client, node)["assignments"]
    clock.advance(seconds=5)
    reported_at = clock.now
    _sync(client, node, [_report(assignment, "running", 3)], accept=False)
    first = _job(client, student_headers, job["id"])["last_report_at"]
    assert first is not None and first.startswith(reported_at.strftime("%Y-%m-%dT%H:%M:%S"))
    clock.advance(seconds=30)
    _sync(client, node, [_report(assignment, "running", 4)], accept=False)
    second = _job(client, student_headers, job["id"])["last_report_at"]
    assert second > first
    assert second.startswith(clock.now.strftime("%Y-%m-%dT%H:%M:%S"))


def test_last_report_at_unchanged_by_an_unrelated_nodes_sync(
    client, student_headers, node, submit, clock, enroll, inventory_factory
):
    job = submit(student_headers)
    [assignment] = _sync(client, node)["assignments"]
    _sync(client, node, [_report(assignment, "running", 1)], accept=False)
    before = _job(client, student_headers, job["id"])["last_report_at"]
    other = enroll(inventory_factory(hostname="bystander"))[1]
    clock.advance(seconds=10)
    _sync(client, other, accept=False)
    assert _job(client, student_headers, job["id"])["last_report_at"] == before


def test_last_report_at_unchanged_by_fenced_report(
    client, student_headers, node, submit, clock, enroll, inventory_factory
):
    job = submit(student_headers)
    [first] = _sync(client, node)["assignments"]
    _sync(client, node, [_report(first, "running", 1)], accept=False)
    clock.advance(seconds=2 * LEASE + 1)
    other = enroll(inventory_factory(hostname="lab-b-08"))[1]
    _sync(client, other, accept=False)  # reaps: requeued, report time cleared
    assert _job(client, student_headers, job["id"])["last_report_at"] is None
    [second] = _sync(client, other)["assignments"]
    assert second["attempt"] == first["attempt"] + 1
    assert _job(client, student_headers, job["id"])["last_report_at"] is None

    clock.advance(seconds=5)
    stale = _sync(client, node, [_report(first, "running", 2)], accept=False)
    assert stale["cancel"] == [job["id"]]  # fenced: old node, old attempt
    assert _job(client, student_headers, job["id"])["last_report_at"] is None

    clock.advance(seconds=5)
    _sync(client, other, [_report(second, "running", 1)], accept=False)
    reported = _job(client, student_headers, job["id"])["last_report_at"]
    assert reported is not None
    clock.advance(seconds=5)
    _sync(client, node, [_report(first, "completed", 10, result=_result(10))], accept=False)
    assert _job(client, student_headers, job["id"])["last_report_at"] == reported


def test_last_report_at_cleared_on_requeue(client, student_headers, node, submit, clock):
    job = submit(student_headers)
    [assignment] = _sync(client, node)["assignments"]
    _sync(client, node, [_report(assignment, "running", 1)], accept=False)
    assert _job(client, student_headers, job["id"])["last_report_at"] is not None
    _sync(client, node, [], accept=False)  # the node no longer has the job: requeued
    requeued = _job(client, student_headers, job["id"])
    assert requeued["state"] == "queued" and requeued["last_report_at"] is None


def test_last_report_at_cleared_when_a_lease_expires(client, student_headers, node, submit, clock):
    job = submit(student_headers)
    [assignment] = _sync(client, node)["assignments"]
    _sync(client, node, [_report(assignment, "running", 1)], accept=False)
    clock.advance(seconds=2 * LEASE + 1)
    after = _job(client, student_headers, job["id"])  # GET reaps first
    assert after["state"] == "queued" and after["last_report_at"] is None


def test_finished_job_keeps_its_last_report_time(client, student_headers, node, submit, clock):
    job = submit(student_headers, units=5)
    [assignment] = _sync(client, node)["assignments"]
    clock.advance(seconds=3)
    _sync(client, node, [_report(assignment, "completed", 5, result=_result(5))], accept=False)
    done = _job(client, student_headers, job["id"])
    assert done["state"] == "succeeded"
    assert done["last_report_at"].startswith(clock.now.strftime("%Y-%m-%dT%H:%M:%S"))
