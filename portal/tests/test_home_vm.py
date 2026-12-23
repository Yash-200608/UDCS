"""Home and job-list view-models: G1 tiles, hero inputs, recent activity, job rows."""

from __future__ import annotations

import dataclasses
import re
import uuid
from datetime import UTC, datetime, timedelta

import pytest

from udcs_portal.viewmodels.home import (
    activity_text,
    build_home,
    own_live_jobs,
    recent_activity,
    stat_tiles,
)
from udcs_portal.viewmodels.jobs import job_row, job_rows, log_rows
from udcs_portal.viewmodels.journey import parse_log

NOW = datetime(2026, 12, 3, 12, 0, tzinfo=UTC)
NODE_ID = "5f0c2f7e-1111-4222-8333-444455556666"
BANNED = re.compile(
    r"\bstudents?\b|someone is using|user returned|resumes? in\b|\bsuccessfully\b|\bplease\b|!",
    re.I,
)
SUPPRESSED = "Pool activity appears once at least {k} computers report"


def ago(seconds: float) -> str:
    return (NOW - timedelta(seconds=seconds)).isoformat()


def summary(**utilization) -> dict:
    return {
        "generated_at": NOW.isoformat(),
        "online_nodes": 1,
        "offline_nodes": 0,
        "maintenance_nodes": 0,
        "pending_nodes": 2,
        "total_logical_cores": 12,
        "total_memory_bytes": 16 * 1024**3,
        "available_memory_bytes": 9 * 1024**3,
        "gpu_count": 1,
        "gpu_memory_total_bytes": 12 * 1024**3,
        "gpu_models": [{"name": "RTX 3060", "memory_total_bytes": 1, "count": 1}],
        "utilization": utilization or {"suppressed": True, "k": 5},
    }


VISIBLE = {
    "suppressed": False,
    "k": 5,
    "nodes_reporting": 40,
    "cpu": {"udcs_percent": 10, "total_percent": 40},
    "memory": {"udcs_percent": 20, "total_percent": 60},
    "gpu": {"suppressed": False, "gpus_reporting": 6, "udcs_percent": 10, "total_percent": 30},
    "occupancy": {"in_use_locally": 10, "of_nodes": 40},
    "jobs_running": 5,
}


def strings(value) -> list[str]:
    if isinstance(value, str):
        return [value]
    if dataclasses.is_dataclass(value):
        return [s for f in dataclasses.fields(value) for s in strings(getattr(value, f.name))]
    if isinstance(value, list | tuple):
        return [s for item in value for s in strings(item)]
    return []


def test_g1_suppressed_tiles_show_only_the_threshold():
    tiles = {t.key: t for t in stat_tiles(summary(suppressed=True, k=7))}
    for key in ("cpu_use", "memory_use", "occupancy"):
        assert tiles[key].hidden and tiles[key].value is None
        assert tiles[key].note == SUPPRESSED.format(k=7)
    assert tiles["cores"].value == "12"
    assert tiles["memory"].value == "9.0 GiB" and tiles["memory"].detail == "of 16.0 GiB online"
    assert tiles["gpus"].value == "1" and tiles["gpus"].detail == "1 x RTX 3060"


@pytest.mark.parametrize(
    "utilization", [None, {}, {"suppressed": "no"}, {"suppressed": None, "k": 5}, []]
)
def test_g1_missing_or_malformed_fails_closed(utilization):
    data = summary()
    data["utilization"] = utilization
    tiles = {t.key: t for t in stat_tiles(data)}
    assert tiles["cpu_use"].hidden
    assert tiles["cpu_use"].note == SUPPRESSED.format(k=5)


def test_g1_visible_values_are_labelled_about():
    tiles = {t.key: t for t in stat_tiles(summary(**VISIBLE))}
    assert tiles["cpu_use"].value == "about 40%" and tiles["cpu_use"].detail == "UDCS about 10%"
    assert tiles["memory_use"].value == "about 60%"
    assert tiles["occupancy"].value == "about 10"
    assert tiles["occupancy"].detail == "of about 40 lab computers are in use by people right now"
    assert tiles["gpus"].detail == "1 x RTX 3060; about 30% in use"
    assert not any(t.hidden for t in tiles.values())


def test_summary_unavailable():
    home = build_home(None, [], {}, now=NOW)
    assert not home.available and home.scene is None
    assert home.platform_caption is None and home.pending_text is None
    assert all(t.value is None and t.note == "Not available right now" for t in home.tiles)


def test_home_hero_and_captions():
    home = build_home(summary(), [], {}, now=NOW)
    assert home.scene is not None and len(home.scene.cubes) == 1
    assert home.scene.link is None
    assert home.platform_caption == "12 cores · 16.0 GiB memory · 1 GPU"
    assert home.pending_text == "2 computers are waiting for approval"


def jobdict(state="running", local="running", report=5, **extra) -> dict:
    base = {
        "id": str(uuid.uuid4()),
        "name": "demo",
        "kind": "cpu",
        "state": state,
        "local_state": local,
        "total_units": 1000,
        "units_done": 250,
        "progress": 0.25,
        "attempt": 1,
        "created_at": ago(3600),
        "started_at": ago(600),
        "last_report_at": ago(report) if report is not None else None,
        "node_id": NODE_ID,
    }
    base.update(extra)
    return base


def test_own_live_jobs_counts_only_live_fresh_running_jobs():
    jobs = [
        jobdict(),
        jobdict(local="throttled"),
        jobdict(local="checkpointing"),
        jobdict(local="paused"),
        jobdict(report=300),  # stale
        jobdict(state="assigned", local=None, report=None),
        jobdict(state="succeeded", local="completed"),
        "junk",
    ]
    assert own_live_jobs(jobs, now=NOW) == 3
    home = build_home(summary(), jobs, {}, now=NOW)
    assert home.own_live == 3 and home.scene.link is not None


def test_hero_link_counts_running_jobs_beyond_the_recent_list():
    """Regression: "Your work" shows only the newest jobs, which can all be queued
    while older ones run; the hero's live link must still reflect the running ones."""
    recent = [jobdict(state="queued", local=None, report=None) for _ in range(5)]
    running = [jobdict(), jobdict(local="throttled")]
    home = build_home(summary(), recent, {}, now=NOW, running_jobs=running)
    assert home.own_live == 2 and home.scene.link is not None
    without = build_home(summary(), recent, {}, now=NOW)
    assert without.own_live == 0 and without.scene.link is None


def logs_for(job_id_attempt: int = 1) -> list[dict]:
    lines = [
        (3600, "controller", "submitted: cpu x 1000 units"),
        (3500, "controller", "assigned (attempt 1)"),
        (3400, "agent", "started (host)"),
        (3399, "controller", "running on node"),
        (3000, "agent", "paused"),
        (2900, "agent", "resumed"),
        (2800, "agent", "evicting:memory_critical"),
        (2790, "agent", "evicted_checkpointed"),
        (2700, "agent", "central checkpoint unavailable (boom); starting from 0"),
        (2600, "controller", "attempt 1 failed: secret error text from node lab-pc-17"),
        (2600, "controller", "requeued: retry after failure"),
        (2500, "controller", "cancelled: by alice"),
    ]
    return [
        {"id": i + 1, "at": ago(t), "attempt": job_id_attempt, "source": s, "message": m}
        for i, (t, s, m) in enumerate(lines)
    ]


def test_recent_activity_wording_order_and_limit():
    job = jobdict(name="Prime sweep")
    items = recent_activity([job], {job["id"]: logs_for()}, now=NOW)
    assert len(items) == 8
    assert items[0].text == "Cancelled by UDCS IT"
    assert [i.text for i in items[:4]] == [
        "Cancelled by UDCS IT",
        "Back in the queue",
        "Attempt 1 failed",
        "Stopped for now, progress saved",
    ]
    assert all(i.job_name == "Prime sweep" and i.href == f"/jobs/{job['id']}" for i in items)
    texts = " ".join(strings(items))
    assert "secret error" not in texts and "lab-pc-17" not in texts and NODE_ID not in texts
    assert "central checkpoint unavailable" not in texts
    assert not BANNED.search(texts)
    assert items[0].when == "41 min ago"


def test_recent_activity_tolerates_missing_logs():
    job = jobdict()
    assert recent_activity([job], {job["id"]: None}, now=NOW) == []
    assert recent_activity("junk", {}, now=NOW) == []


@pytest.mark.parametrize(
    ("message", "source", "expected"),
    [
        ("evicting:long_pause", "agent", "Stopping after a long pause"),
        ("exited:3", "agent", "Stopped with exit code 3"),
        ("resumed from central checkpoint v2 at 5000 units", "agent", "Continued from 5,000 units"),
        (
            "assigned (attempt 2, resume from 50 units)",
            "controller",
            "Assigned to a lab machine (attempt 2)",
        ),
        ("start_failed: access denied", "agent", "Could not start on the lab machine"),
        ("succeeded: result verified", "controller", "Succeeded"),
    ],
)
def test_activity_text(message, source, expected):
    event = parse_log({"id": 1, "at": ago(5), "attempt": 2, "source": source, "message": message})
    assert event is not None
    assert activity_text(event)[0] == expected


def test_job_row():
    job = jobdict(name="")
    row = job_row(job, now=NOW)
    assert row.name == "Untitled CPU job" and not row.named
    assert row.kind_label == "CPU" and row.progress == 25
    assert row.pill == "work" and row.pill_label == "Running"
    assert row.created == "1 h ago" and row.updated == "just now"
    assert row.href == f"/jobs/{job['id']}"
    assert row.created_time is not None and row.created_time.iso.endswith("Z")
    memory = job_row(jobdict(kind="memory", name=None), now=NOW)
    assert memory.name == "Untitled memory job"


def test_job_row_hostile_and_unknown_values():
    hostile = "<script>alert(1)</script>" + chr(0x202E) + "\x00\n" + "x" * 300
    row = job_row(
        jobdict(name=hostile, id="../../admin", kind="quantum", state="blocked", progress=9),
        now=NOW,
    )
    assert row.href is None
    assert len(row.name) <= 80 and chr(0x202E) not in row.name and "\x00" not in row.name
    assert row.name.startswith("<script>")  # kept as text; templates escape it
    assert row.kind_label == "Quantum" and row.pill_label == "Not recognised"
    assert row.progress == 100  # 9 is clamped to 1.0
    stale = job_row(jobdict(report=600), now=NOW)
    assert stale.pill == "neutral"
    done = job_row(jobdict(state="succeeded", local="completed", progress=0.9999), now=NOW)
    assert done.progress == 100 and done.terminal
    assert len(job_rows([jobdict(), None, "x"], now=NOW)) == 1


def test_log_rows_keep_every_line_cleaned():
    logs = [
        *logs_for(),
        {"id": 99, "at": "bad", "attempt": 1, "source": "?", "message": "a\x1b[31mb" + chr(0x2066)},
    ]
    rows = log_rows(logs)
    assert len(rows) == len(logs)
    assert rows[2].source_label == "Lab machine" and rows[0].source_label == "UDCS"
    assert rows[-1].source == "other" and rows[-1].time is None
    assert rows[-1].message == "a[31mb"
