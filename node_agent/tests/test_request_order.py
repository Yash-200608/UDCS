"""Queued workload requests apply in submission order (a remove then an add must not swap).

Windows' wall clock ticks every ~15.6 ms, so several requests queued back to back share a
`time.time_ns()` value; the file names must still sort in submission order."""

from __future__ import annotations

import json
import time

from udcs_agent.workloads.manager import WorkloadManager


def test_requests_queued_within_one_clock_tick_keep_their_submission_order(tmp_path, monkeypatch):
    monkeypatch.setattr(time, "time_ns", lambda: 1_700_000_000_000_000_000)  # a frozen clock
    for number in range(40):
        WorkloadManager.queue_request(tmp_path, "remove", workload_id=f"job-{number:03d}")
    folder = tmp_path / "workloads" / "requests"
    ordered = sorted(folder.glob("*.json"), key=lambda p: p.name)
    ids = [json.loads(p.read_text(encoding="utf-8"))["id"] for p in ordered]
    assert ids == [f"job-{n:03d}" for n in range(40)]


def test_names_never_go_backwards_when_the_clock_does(tmp_path, monkeypatch):
    ticks = iter([2_000, 1_000, 1_500])
    monkeypatch.setattr(time, "time_ns", lambda: next(ticks) + 10**18)
    for number in range(3):
        WorkloadManager.queue_request(tmp_path, "remove", workload_id=f"job-{number:03d}")
    folder = tmp_path / "workloads" / "requests"
    ids = [
        json.loads(p.read_text(encoding="utf-8"))["id"]
        for p in sorted(folder.glob("*.json"), key=lambda p: p.name)
    ]
    assert ids == ["job-000", "job-001", "job-002"]
