"""Task arrays from the researcher's side (ADR 0005, M6a): `submit --tasks`, `status`,
`groups`, `cancel` and `fetch` on a group id, against the real controller in-process."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from udcs_client.output import Exit

GROUP_ID = re.compile(r"array ([0-9a-f-]{36})")


def _submit_array(logged_in, *extra: str) -> str:
    result = logged_in("submit", "--catalog", "cpu", "--units", "50", "--tasks", "3", *extra)
    assert result.code == 0, result.err
    match = GROUP_ID.search(result.out)
    assert match, result.out
    return match.group(1)


def _run_task(node, group_id: str, h, app, *, units: int = 50) -> dict:
    """The node takes the next task and finishes it (catalog)."""
    assignment = node.take()
    node.complete(assignment["job_id"], assignment["attempt"], units=units)
    return assignment


def test_submit_tasks_creates_one_group_with_n_tasks(h, logged_in, app):
    result = logged_in("submit", "--catalog", "cpu", "--units", "50", "--tasks", "3", "--name", "w")
    assert result.code == 0, result.err
    assert "3 tasks" in result.out and "udcs status" in result.out
    ada = h.api_client(app, "ada")
    [group] = ada.get("/job-groups").json()
    assert group["task_count"] == 3 and group["name"] == "w" and group["mode"] == "array"
    tasks = ada.get(f"/job-groups/{group['id']}/tasks").json()
    assert [t["name"] for t in tasks] == ["w[0]", "w[1]", "w[2]"]
    assert ada.get("/jobs").json().__len__() == 3  # tasks are ordinary jobs too


def test_max_failures_is_passed_through_and_needs_tasks(h, logged_in, app):
    ok = logged_in("submit", "--catalog", "cpu", "--tasks", "4", "--max-failures", "1")
    assert ok.code == 0, ok.err
    [group] = h.api_client(app, "ada").get("/job-groups").json()
    assert group["max_failures"] == 1
    alone = logged_in("submit", "--catalog", "cpu", "--max-failures", "1")
    assert alone.code == Exit.USAGE and "--tasks" in alone.err


@pytest.mark.parametrize("count", ["0", "-2", "1001", "many"])
def test_task_count_is_checked_before_anything_is_sent(logged_in, count, capsys):
    with pytest.raises(SystemExit) as exit_info:
        logged_in("submit", "--catalog", "cpu", "--tasks", count)
    assert exit_info.value.code == 2
    assert logged_in.sent("POST", "/job-groups") == 0
    capsys.readouterr()


def test_without_tasks_submit_still_makes_a_plain_job(h, logged_in, app):
    assert logged_in("submit", "--catalog", "cpu", "--units", "10").code == 0
    ada = h.api_client(app, "ada")
    assert ada.get("/job-groups").json() == []
    assert logged_in.sent("POST", "/job-groups") == 0


def test_status_and_groups_show_counts(h, logged_in, app):
    gid = _submit_array(logged_in)
    status = logged_in("status", gid)
    assert status.code == 0, status.err
    assert gid in status.out and "queued" in status.out and "3 tasks" in status.out
    assert "0 succeeded" in status.out and "3 queued" in status.out

    node = h.SimulatedNode(app)
    _run_task(node, gid, h, app)
    status = logged_in("status", gid)
    assert "1 succeeded" in status.out and "2 queued" in status.out and "running" in status.out

    listing = logged_in("groups")
    assert listing.code == 0 and gid in listing.out and "1 succeeded" in listing.out
    assert "no groups" in logged_in("groups", "--state", "failed").out


def test_status_of_a_plain_job_is_unchanged(h, logged_in):
    submitted = logged_in("submit", "--catalog", "cpu", "--units", "1000")
    job_id = submitted.out.split()[3]
    assert "catalog cpu" in logged_in("status", job_id).out


def test_unknown_and_foreign_ids_are_not_found(h, logged_in, app):
    gid = (
        h.api_client(app, "bob")
        .post(
            "/job-groups",
            json={
                "name": "b",
                "mode": "array",
                "tasks": 2,
                "template": {"kind": "cpu", "total_units": 5},
            },
        )
        .json()["id"]
    )
    for command in ("status", "fetch", "cancel"):
        result = logged_in(command, gid, "-y") if command == "cancel" else logged_in(command, gid)
        assert result.code == Exit.USAGE and "not found" in result.err, (command, result.err)
    missing = logged_in("status", "00000000-0000-4000-8000-000000000000")
    assert missing.code == Exit.USAGE and "not found" in missing.err


def test_cancel_a_group_cancels_its_tasks(h, logged_in, app):
    gid = _submit_array(logged_in)
    declined = logged_in("cancel", gid, answers=("n",))
    assert declined.code == Exit.USAGE
    cancelled = logged_in("cancel", gid, "-y")
    assert cancelled.code == 0, cancelled.err
    assert "cancelled" in cancelled.out and "3 cancelled" in cancelled.out
    assert h.api_client(app, "ada").get(f"/job-groups/{gid}").json()["state"] == "cancelled"


def test_fetch_a_catalog_group_verifies_every_task(h, logged_in, app):
    gid = _submit_array(logged_in)
    node = h.SimulatedNode(app)
    early = logged_in("fetch", gid)
    assert early.code == Exit.USAGE and "succeeded" in early.err
    for _ in range(3):
        _run_task(node, gid, h, app)
    fetched = logged_in("fetch", gid)
    assert fetched.code == 0, fetched.err
    assert fetched.out.count("verified: checksum") == 3
    assert "task 0" in fetched.out and "task 2" in fetched.out
    assert "NOT verified" not in fetched.out


def test_fetch_a_package_group_into_one_directory_per_task(h, logged_in, project, app, tmp_path):
    h.set_user_code(app, True)  # in memory: a simulated node reports outputs, nothing runs
    submitted = logged_in("submit", "-C", str(project), "--yes", "--tasks", "2")
    assert submitted.code == 0, submitted.err
    gid = GROUP_ID.search(submitted.out).group(1)
    node = h.SimulatedNode(app)
    ada = h.api_client(app, "ada")
    outputs = {}
    for index in range(2):
        assignment = node.take()
        assert assignment["spec"]["task_index"] == index and assignment["spec"]["task_count"] == 2
        files = {"result.csv": f"task,{index}\n".encode(), f"only{index}.txt": b"x"}
        node.report_outputs(assignment["job_id"], assignment["attempt"], files)
        node.complete(assignment["job_id"], assignment["attempt"])
        outputs[index] = files
    assert ada.get(f"/job-groups/{gid}").json()["state"] == "succeeded"

    target = tmp_path / "results"
    fetched = logged_in("fetch", gid, "-o", str(target))
    assert fetched.code == 0, fetched.err
    for index, files in outputs.items():
        for relative, data in files.items():
            assert (target / f"task-{index}" / relative).read_bytes() == data
        receipt = json.loads((target / f"task-{index}" / "udcs-receipt.json").read_text("utf-8"))
        assert receipt["job_id"] and receipt["package"]
    assert "2 of 2 tasks" in fetched.out

    # Never overwrites: a second fetch needs --resume, which re-verifies and downloads nothing.
    refused = logged_in("fetch", gid, "-o", str(target))
    assert refused.code == Exit.USAGE and "--resume" in refused.err
    resumed = logged_in("fetch", gid, "-o", str(target), "--resume")
    assert resumed.code == 0 and "0 B downloaded" in resumed.out


def test_incomplete_groups_fetch_only_succeeded_tasks_when_asked(h, logged_in, app):
    gid = _submit_array(logged_in)
    node = h.SimulatedNode(app)
    _run_task(node, gid, h, app)  # one of three
    refused = logged_in("fetch", gid)
    assert refused.code == Exit.USAGE and "--allow-incomplete" in refused.err
    partial = logged_in("fetch", gid, "--allow-incomplete")
    assert partial.code == 0, partial.err
    assert partial.out.count("verified: checksum") == 1
    assert "1 of 3 tasks" in partial.out and "task 1: queued" in partial.out


def test_a_catalog_task_with_a_wrong_result_is_reported_not_trusted(h, logged_in, app, monkeypatch):
    gid = _submit_array(logged_in)
    node = h.SimulatedNode(app)
    for _ in range(3):
        _run_task(node, gid, h, app)
    from udcs_client.api import Api

    real = Api.result

    def lying(self, job_id):
        body = real(self, job_id)
        body["result"]["checksum"] = "1"  # a compromised controller answering with a bad sum
        return body

    monkeypatch.setattr(Api, "result", lying)
    fetched = logged_in("fetch", gid)
    assert fetched.code == Exit.VERIFICATION and "NOT verified" in fetched.out


def test_task_listings_from_the_controller_cannot_choose_paths(
    h, logged_in, project, app, tmp_path, monkeypatch
):
    gid = _submit_array(logged_in)
    from udcs_client.api import Api

    def hostile(self, group_id):
        return [{"id": "not-a-uuid", "task_index": "../../escape", "state": "succeeded"}]

    monkeypatch.setattr(Api, "group_tasks", hostile)
    node = h.SimulatedNode(app)
    for _ in range(3):
        _run_task(node, gid, h, app)
    target = tmp_path / "results"
    fetched = logged_in("fetch", gid, "-o", str(target))
    assert fetched.code == Exit.VERIFICATION
    assert not (tmp_path.parent / "escape").exists() and not Path("escape").exists()
