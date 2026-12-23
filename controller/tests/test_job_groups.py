"""Task arrays (ADR 0005, M6a): creation, validation, access, aggregation, cancel."""

from __future__ import annotations

import pytest

from udcs_shared.agent_api import PROTOCOL_VERSION
from udcs_shared.jobs import expected_checksum

API = "/api/v1"


def _sync(client, headers, reports=(), *, kinds=("cpu",), slots=8, memory_mb=8192, accept=True):
    response = client.post(
        f"{API}/agent/jobs/sync",
        headers=headers,
        json={
            "protocol_version": PROTOCOL_VERSION,
            "reports": list(reports),
            "capacity": {
                "accept": accept,
                "slots": slots,
                "kinds": list(kinds),
                "memory_available_mb": memory_mb,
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


def _held(*assignments):
    """Reports for jobs the node still holds: a sync must mention every one of them, or the
    controller concludes the node lost the job and requeues it."""
    return [_report(a, "running", 1) for a in assignments]


def _ok(assignment, units):
    result = {"units": units, "checksum": str(expected_checksum(units))}
    return _report(assignment, "completed", units, result=result)


def _bad(assignment, units):
    return _report(assignment, "completed", units, result={"units": units, "checksum": "1"})


@pytest.fixture
def node(enroll):
    return enroll()[1]


@pytest.fixture
def make_group(client):
    def _make(headers, *, tasks=3, name="sweep", units=10, expect=201, **extra):
        body = {
            "name": name,
            "mode": "array",
            "tasks": tasks,
            "template": {"kind": "cpu", "total_units": units},
            **extra,
        }
        response = client.post(f"{API}/job-groups", headers=headers, json=body)
        assert response.status_code == expect, response.text
        return response.json()

    return _make


def _group(client, headers, group_id):
    response = client.get(f"{API}/job-groups/{group_id}", headers=headers)
    assert response.status_code == 200, response.text
    return response.json()


def _tasks(client, headers, group_id, **params):
    response = client.get(f"{API}/job-groups/{group_id}/tasks", headers=headers, params=params)
    assert response.status_code == 200, response.text
    return response.json()


def _tune(app, **changes):
    app.state.settings = app.state.settings.model_copy(update=changes)


# -- creation and validation --------------------------------------------------------------


def test_creates_a_group_with_indexed_named_queued_tasks(client, student_headers, make_group):
    created = make_group(student_headers, tasks=3, name="sweep", units=7)
    assert created["mode"] == "array" and created["state"] == "queued"
    assert created["task_count"] == 3 and created["max_failures"] is None
    assert created["counts"] == {
        "queued": 3,
        "assigned": 0,
        "running": 0,
        "succeeded": 0,
        "failed": 0,
        "cancelled": 0,
    }
    assert created["progress"] == 0 and created["failed_tasks"] == []
    assert created["template"]["kind"] == "cpu" and created["template"]["total_units"] == 7

    tasks = _tasks(client, student_headers, created["id"])
    assert [t["task_index"] for t in tasks] == [0, 1, 2]
    assert [t["name"] for t in tasks] == ["sweep[0]", "sweep[1]", "sweep[2]"]
    assert all(t["group_id"] == created["id"] and t["state"] == "queued" for t in tasks)
    assert all(t["total_units"] == 7 for t in tasks)
    # A task is an ordinary job: it can be fetched and logs exist.
    single = client.get(f"{API}/jobs/{tasks[1]['id']}", headers=student_headers).json()
    assert single["task_index"] == 1 and single["group_id"] == created["id"]
    logs = client.get(f"{API}/jobs/{tasks[1]['id']}/logs", headers=student_headers).json()
    assert logs and logs[0]["message"].startswith("submitted")


def test_plain_jobs_have_no_group_fields(client, student_headers):
    job = client.post(
        f"{API}/jobs", headers=student_headers, json={"kind": "cpu", "total_units": 5}
    ).json()
    assert job["group_id"] is None and job["task_index"] is None


@pytest.mark.parametrize("tasks", [0, -1, 1001])
def test_task_count_is_bounded(client, student_headers, make_group, tasks):
    make_group(student_headers, tasks=tasks, expect=422)


def test_boundary_task_counts_are_accepted(client, student_headers, make_group):
    assert make_group(student_headers, tasks=1)["task_count"] == 1
    assert make_group(student_headers, tasks=1000)["task_count"] == 1000


def test_unknown_modes_and_catalog_gangs_are_refused(client, student_headers):
    # `gang` is real since M6b, but a catalog gang needs the gang_allow_catalog test setting
    for mode in ("gang", "mpi", ""):
        response = client.post(
            f"{API}/job-groups",
            headers=student_headers,
            json={
                "name": "g",
                "mode": mode,
                "tasks": 2,
                "template": {"kind": "cpu", "total_units": 1},
            },
        )
        assert response.status_code == 422, (mode, response.text)


def test_template_is_validated_like_a_job(client, student_headers, make_group):
    # catalog templates need total_units
    response = client.post(
        f"{API}/job-groups",
        headers=student_headers,
        json={"name": "g", "mode": "array", "tasks": 2, "template": {"kind": "cpu"}},
    )
    assert response.status_code == 422
    for bad in (
        {"kind": "cpu", "total_units": 0},
        {"kind": "cpu", "total_units": 5, "memory_mb": 8},
        {"kind": "bogus", "total_units": 5},
        {"kind": "cpu", "total_units": 5, "name": "nope"},  # name belongs to the group
    ):
        make_group(student_headers, template=bad, expect=422)
    make_group(student_headers, max_failures=-1, expect=422)
    make_group(student_headers, name="x" * 121, expect=422)


def test_priority_needs_manage_jobs(client, student_headers, admin_headers, make_group):
    template = {"kind": "cpu", "total_units": 5, "priority": 5}
    make_group(student_headers, template=template, expect=403)
    created = make_group(admin_headers, template=template)
    assert created["priority"] == 5
    assert {t["priority"] for t in _tasks(client, admin_headers, created["id"])} == {5}


def test_package_groups_are_refused_while_user_code_is_disabled(
    client, student_headers, make_group
):
    make_group(
        student_headers,
        template={"kind": "cpu", "package": "a" * 64},
        expect=403,
    )


def test_unauthenticated_is_rejected(client):
    assert client.post(f"{API}/job-groups", json={}).status_code == 401
    assert client.get(f"{API}/job-groups").status_code == 401


def test_queued_task_cap_is_per_owner_and_explains_itself(
    app, client, student_headers, make_user, login, make_group
):
    _tune(app, max_queued_tasks_per_user=5)
    make_group(student_headers, tasks=3)
    refused = make_group(student_headers, tasks=3, expect=429)
    assert "5" in refused["detail"] and "queued" in refused["detail"]
    # Nothing was half-created by the refused request.
    groups = client.get(f"{API}/job-groups", headers=student_headers).json()
    assert len(groups) == 1
    make_group(student_headers, tasks=2)  # exactly at the cap
    make_user("other")
    make_group(login("other"), tasks=5)  # another owner has their own allowance


def test_group_tasks_do_not_eat_the_single_job_allowance(app, client, student_headers, make_group):
    _tune(app, max_active_jobs_per_user=2)
    make_group(student_headers, tasks=10)
    for _ in range(2):
        ok = client.post(
            f"{API}/jobs", headers=student_headers, json={"kind": "cpu", "total_units": 5}
        )
        assert ok.status_code == 201
    refused = client.post(
        f"{API}/jobs", headers=student_headers, json={"kind": "cpu", "total_units": 5}
    )
    assert refused.status_code == 429


# -- access control -----------------------------------------------------------------------


def test_groups_are_private_to_their_owner(
    client, student_headers, admin_headers, make_user, login, make_group
):
    created = make_group(student_headers, tasks=2)
    make_user("mallory")
    mallory = login("mallory")
    gid = created["id"]
    for method, path in (
        ("get", f"/job-groups/{gid}"),
        ("get", f"/job-groups/{gid}/tasks"),
        ("post", f"/job-groups/{gid}/cancel"),
    ):
        assert getattr(client, method)(f"{API}{path}", headers=mallory).status_code == 404, path
    assert client.get(f"{API}/job-groups", headers=mallory).json() == []
    assert client.get(f"{API}/job-groups?all=true", headers=mallory).json() == []
    # Unknown ids look the same as someone else's.
    missing = "00000000-0000-4000-8000-000000000000"
    assert client.get(f"{API}/job-groups/{missing}", headers=mallory).status_code == 404
    # The owner is unaffected; a manager sees everything.
    assert _group(client, student_headers, gid)["id"] == gid
    assert _group(client, admin_headers, gid)["id"] == gid
    assert client.get(f"{API}/job-groups", headers=admin_headers).json() == []
    seen = client.get(f"{API}/job-groups?all=true", headers=admin_headers).json()
    assert [g["id"] for g in seen] == [gid]


def test_group_listing_pages_newest_first(client, student_headers, clock, make_group):
    ids = []
    for i in range(3):
        clock.advance(seconds=1)
        ids.append(make_group(student_headers, tasks=1, name=f"g{i}")["id"])
    first = client.get(f"{API}/job-groups?limit=2", headers=student_headers)
    assert [g["id"] for g in first.json()] == [ids[2], ids[1]]
    cursor = first.headers["X-Next-Cursor"]
    second = client.get(f"{API}/job-groups?limit=2&before={cursor}", headers=student_headers)
    assert [g["id"] for g in second.json()] == [ids[0]]
    assert "X-Next-Cursor" not in second.headers
    assert client.get(f"{API}/job-groups?before=junk", headers=student_headers).status_code == 422


def test_task_listing_pages_by_index(client, student_headers, make_group):
    gid = make_group(student_headers, tasks=5)["id"]
    page = _tasks(client, student_headers, gid, limit=2)
    assert [t["task_index"] for t in page] == [0, 1]
    page = _tasks(client, student_headers, gid, limit=10, after=1)
    assert [t["task_index"] for t in page] == [2, 3, 4]


# -- scheduling carries the task identity -------------------------------------------------


def test_assignments_carry_task_index_and_count(client, student_headers, node, make_group):
    gid = make_group(student_headers, tasks=3)["id"]
    plain = client.post(
        f"{API}/jobs", headers=student_headers, json={"kind": "cpu", "total_units": 5}
    ).json()
    assignments = _sync(client, node)["assignments"]
    by_job = {a["job_id"]: a for a in assignments}
    tasks = _tasks(client, student_headers, gid)
    for task in tasks:
        spec = by_job[task["id"]]["spec"]
        assert spec["task_index"] == task["task_index"] and spec["task_count"] == 3
    assert "task_index" not in by_job[plain["id"]]["spec"]  # old agents never see new keys


# -- state aggregation --------------------------------------------------------------------


def test_group_runs_then_succeeds_when_every_task_succeeds(
    client, student_headers, node, make_group, clock
):
    gid = make_group(student_headers, tasks=3, units=10)["id"]
    assert _group(client, student_headers, gid)["state"] == "queued"

    assignments = _sync(client, node, slots=3)["assignments"]
    assert len(assignments) == 3
    assert _group(client, student_headers, gid)["state"] == "running"  # assigned counts
    assert _group(client, student_headers, gid)["counts"]["assigned"] == 3

    clock.advance(seconds=5)
    _sync(client, node, [_report(a, "running", 5) for a in assignments], accept=False)
    assert _group(client, student_headers, gid)["counts"]["running"] == 3

    # Two finish: still running, with partial progress.
    _sync(client, node, [_ok(a, 10) for a in assignments[:2]] + _held(assignments[2]), accept=False)
    partial = _group(client, student_headers, gid)
    assert partial["state"] == "running" and partial["finished_at"] is None
    assert partial["counts"]["succeeded"] == 2
    assert partial["progress"] == pytest.approx(2 / 3)

    _sync(client, node, [_ok(assignments[2], 10)], accept=False)
    done = _group(client, student_headers, gid)
    assert done["state"] == "succeeded" and done["progress"] == 1.0
    assert done["finished_at"] is not None and done["failed_tasks"] == []
    assert done["counts"]["succeeded"] == 3


def test_group_with_a_failed_task_fails_after_all_tasks_finish(
    app, client, student_headers, node, make_group
):
    _tune(app, job_max_failures=1)
    gid = make_group(student_headers, tasks=3)["id"]
    a = _sync(client, node)["assignments"]
    tasks = {t["id"]: t["task_index"] for t in _tasks(client, student_headers, gid)}
    bad = next(x for x in a if tasks[x["job_id"]] == 1)
    others = [x for x in a if x is not bad]
    _sync(client, node, [_bad(bad, 10), *_held(*others)], accept=False)
    # No max_failures: the other tasks keep going and the group is not finished yet.
    mid = _group(client, student_headers, gid)
    assert mid["state"] == "running" and mid["failed_tasks"] == [1]
    assert mid["counts"]["failed"] == 1 and mid["counts"]["running"] == 2
    _sync(client, node, [_ok(x, 10) for x in others], accept=False)
    final = _group(client, student_headers, gid)
    assert final["state"] == "failed" and final["failed_tasks"] == [1]
    assert final["counts"]["succeeded"] == 2 and final["finished_at"] is not None


def test_requeue_keeps_the_group_running(client, student_headers, node, make_group, clock):
    gid = make_group(student_headers, tasks=2)["id"]
    first, second = _sync(client, node)["assignments"]
    _sync(client, node, [_ok(first, 10), *_held(second)], accept=False)
    clock.advance(seconds=241)  # the node goes silent: the second task's lease expires
    client.get(f"{API}/jobs", headers=student_headers)  # any read reaps leases
    group = _group(client, student_headers, gid)
    assert group["state"] == "running" and group["counts"]["queued"] == 1
    assert group["counts"]["succeeded"] == 1


def test_all_succeeded_or_cancelled_tasks_make_a_cancelled_group(
    client, student_headers, node, make_group
):
    gid = make_group(student_headers, tasks=2)["id"]
    first, second = _sync(client, node)["assignments"]
    cancelled = client.post(f"{API}/jobs/{second['job_id']}/cancel", headers=student_headers)
    assert cancelled.status_code == 200
    mid = _group(client, student_headers, gid)
    assert mid["state"] == "running"  # one task still unfinished
    _sync(client, node, [_ok(first, 10)], accept=False)
    final = _group(client, student_headers, gid)
    assert final["state"] == "cancelled"
    assert final["counts"]["succeeded"] == 1 and final["counts"]["cancelled"] == 1


# -- max_failures ------------------------------------------------------------------------


def test_exceeding_max_failures_cancels_the_rest_and_fails_the_group(
    app, client, student_headers, node, make_group
):
    _tune(app, job_max_failures=1)
    gid = make_group(student_headers, tasks=5, max_failures=1)["id"]
    a = _sync(client, node, slots=3)["assignments"]  # three running, two still queued
    # One failure is within the allowance.
    _sync(client, node, [_bad(a[0], 10), *_held(a[1], a[2])], accept=False)
    assert _group(client, student_headers, gid)["state"] == "running"
    # The second failure exceeds it.
    response = _sync(client, node, [_bad(a[1], 10), *_held(a[2])], accept=False)
    group = _group(client, student_headers, gid)
    assert group["state"] == "failed" and group["finished_at"] is not None
    assert group["counts"]["failed"] == 2 and group["counts"]["cancelled"] == 3
    assert group["counts"]["queued"] == 0 and group["counts"]["assigned"] == 0
    # The node still holds the third task: it is told to stop on its next sync.
    nxt = _sync(client, node, [_report(a[2], "running", 1)], accept=True)
    assert nxt["cancel"] == [a[2]["job_id"]] and nxt["assignments"] == []
    reasons = [
        line["message"]
        for t in _tasks(client, student_headers, gid)
        if t["state"] == "cancelled"
        for line in client.get(f"{API}/jobs/{t['id']}/logs", headers=student_headers).json()
    ]
    assert any("max_failures" in m for m in reasons)
    assert response["cancel"] == [a[2]["job_id"]]  # reported in the same sync, so told at once


def test_max_failures_zero_stops_at_the_first_failure(
    app, client, student_headers, node, make_group
):
    _tune(app, job_max_failures=1)
    gid = make_group(student_headers, tasks=3, max_failures=0)["id"]
    a = _sync(client, node, slots=1)["assignments"]
    _sync(client, node, [_bad(a[0], 10)], accept=False)
    group = _group(client, student_headers, gid)
    assert group["state"] == "failed" and group["counts"]["cancelled"] == 2


def test_failures_within_max_failures_do_not_cancel(app, client, student_headers, node, make_group):
    _tune(app, job_max_failures=1)
    gid = make_group(student_headers, tasks=3, max_failures=1)["id"]
    a = _sync(client, node)["assignments"]
    _sync(client, node, [_bad(a[0], 10), _ok(a[1], 10), _ok(a[2], 10)], accept=False)
    group = _group(client, student_headers, gid)
    assert group["state"] == "failed" and group["counts"]["cancelled"] == 0
    assert group["counts"]["succeeded"] == 2


# -- group cancel ------------------------------------------------------------------------


def test_cancelling_a_group_cancels_every_unfinished_task(
    client, student_headers, node, make_group
):
    gid = make_group(student_headers, tasks=4)["id"]
    a = _sync(client, node, slots=2)["assignments"]
    _sync(client, node, [_ok(a[0], 10), *_held(a[1])], accept=False)  # 1 done, 1 running, 2 queued

    response = client.post(f"{API}/job-groups/{gid}/cancel", headers=student_headers)
    assert response.status_code == 200, response.text
    group = response.json()
    assert group["state"] == "cancelled" and group["finished_at"] is not None
    assert group["counts"]["succeeded"] == 1 and group["counts"]["cancelled"] == 3
    # Finished work is not undone.
    states = {t["task_index"]: t["state"] for t in _tasks(client, student_headers, gid)}
    assert list(states.values()).count("succeeded") == 1

    # The node running one is told to drop it, and nothing queued is handed out.
    sync = _sync(client, node, [_report(a[1], "running", 3)])
    assert sync["cancel"] == [a[1]["job_id"]] and sync["assignments"] == []

    again = client.post(f"{API}/job-groups/{gid}/cancel", headers=student_headers)
    assert again.status_code == 409


def test_a_manager_can_cancel_someone_elses_group(
    client, student_headers, admin_headers, make_group
):
    gid = make_group(student_headers, tasks=2)["id"]
    response = client.post(f"{API}/job-groups/{gid}/cancel", headers=admin_headers)
    assert response.status_code == 200 and response.json()["state"] == "cancelled"


def test_cancel_after_a_failure_still_reports_cancelled(
    app, client, student_headers, node, make_group
):
    _tune(app, job_max_failures=1)
    gid = make_group(student_headers, tasks=3)["id"]
    a = _sync(client, node, slots=1)["assignments"]
    _sync(client, node, [_bad(a[0], 10)], accept=False)
    group = client.post(f"{API}/job-groups/{gid}/cancel", headers=student_headers).json()
    assert group["state"] == "cancelled" and group["failed_tasks"] == [0]
