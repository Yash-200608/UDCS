"""Journey view-model: every (state, local_state), honesty rules, the work strip."""

from __future__ import annotations

import dataclasses
import re
import uuid
from datetime import UTC, datetime, timedelta

import pytest

from udcs_controller.jobs import waiting
from udcs_portal.viewmodels.journey import (
    CHECKSUM_BODY,
    HISTORY_UNAVAILABLE,
    MARKER_KINDS,
    NOT_SAID_WHICH,
    OUTPUTS_BODY,
    PAUSE_BODY,
    SEGMENT_KINDS,
    STEP_STATUSES,
    STRIP_WIDTH,
    Journey,
    build_journey,
    parse_log,
)

T0 = datetime(2026, 12, 3, 9, 0, tzinfo=UTC)
NODE_ID = "5f0c2f7e-1111-4222-8333-444455556666"
BANNED = re.compile(
    r"\bstudents?\b|someone is using|user returned|resumes? in\b|\bsuccessfully\b|\bplease\b|!",
    re.I,
)


def at(seconds: float) -> str:
    return (T0 + timedelta(seconds=seconds)).isoformat()


def job(**overrides) -> dict:
    base = {
        "id": str(uuid.uuid4()),
        "name": "demo",
        "owner_id": str(uuid.uuid4()),
        "kind": "cpu",
        "total_units": 200_000,
        "memory_mb": 256,
        "priority": 0,
        "state": "queued",
        "local_state": None,
        "progress": 0.0,
        "units_done": 0,
        "attempt": 0,
        "failures": 0,
        "requeues": 0,
        "created_at": at(0),
        "started_at": None,
        "finished_at": None,
        "cpu_seconds": 0.0,
        "memory_bytes": 0,
        "error": None,
        "exit_code": None,
        "node_id": NODE_ID,  # present for admins only; must never surface
        "package": None,
        "last_report_at": None,
        "group_id": "future-field",  # unknown extra fields are tolerated
    }
    base.update(overrides)
    return base


class Logs:
    """Builds `JobLogOut` dicts in id order, as the controller returns them."""

    def __init__(self) -> None:
        self.items: list[dict] = []

    def c(self, t: float, attempt: int, message: str) -> Logs:
        return self._add(t, attempt, "controller", message)

    def a(self, t: float, attempt: int, message: str) -> Logs:
        return self._add(t, attempt, "agent", message)

    def _add(self, t: float, attempt: int, source: str, message: str) -> Logs:
        self.items.append(
            {
                "id": len(self.items) + 1,
                "at": at(t),
                "attempt": attempt,
                "source": source,
                "message": message,
            }
        )
        return self


def strings(value) -> list[str]:
    """Every string reachable from a view-model value."""
    if isinstance(value, str):
        return [value]
    if dataclasses.is_dataclass(value):
        return [s for f in dataclasses.fields(value) for s in strings(getattr(value, f.name))]
    if isinstance(value, list | tuple):
        return [s for item in value for s in strings(item)]
    return []


def check_strip(j: Journey) -> None:
    if j.strip is None:
        return
    for track in j.strip.attempts:
        previous = 0
        for seg in track.segments:
            assert seg.kind in SEGMENT_KINDS
            assert 0 <= seg.x0 < seg.x1 <= STRIP_WIDTH, seg
            assert seg.x0 == previous, "segments are contiguous and never overlap"
            previous = seg.x1
            assert seg.label
        if track.segments:
            assert previous == STRIP_WIDTH
        for marker in track.markers:
            assert marker.kind in MARKER_KINDS
            assert 0 <= marker.x <= STRIP_WIDTH
        assert [m.x for m in track.markers] == sorted(m.x for m in track.markers)
        assert track.summary


def check_common(j: Journey) -> None:
    assert j.headline and j.headline[0].isupper()
    assert all(s.status in STEP_STATUSES for s in j.steps)
    assert sum(s.status == "current" for s in j.steps) <= 1
    texts = strings(j)
    for text in texts:
        assert not BANNED.search(text), text
        assert NODE_ID not in text
    check_strip(j)


NOW = T0 + timedelta(seconds=900)
RECENT = at(890)

# (overrides, expected headline, pill, live, terminal)
TABLE = [
    ({"state": "queued"}, "Waiting for a lab machine", "neutral", False, False),
    (
        {"state": "queued", "attempt": 1, "requeues": 1},
        "Back in the queue",
        "neutral",
        False,
        False,
    ),
    ({"state": "assigned", "attempt": 1}, "Assigned to a lab machine", "neutral", False, False),
    (
        {"state": "assigned", "attempt": 1, "local_state": "waiting", "last_report_at": RECENT},
        "On hold on the lab machine",
        "held",
        False,
        False,
    ),
    (
        {"state": "assigned", "attempt": 1, "local_state": "staging", "package": "ab" * 32},
        "Preparing files",
        "neutral",
        False,
        False,
    ),
]
RUNNING_TABLE = {
    "running": ("Running on a lab machine", "work", True),
    "throttled": ("Running at reduced speed", "work", True),
    "checkpointing": ("Saving progress", "work", True),
    "paused": ("Paused on the lab machine", "held", False),
    "waiting": ("On hold on the lab machine", "held", False),
    "evicted": ("Stopped for now", "protected", False),
    "staging": ("Preparing files", "neutral", False),
    "uploading": ("Sending outputs", "neutral", False),
    "completed": ("Finishing", "neutral", False),
    "failed": ("Attempt failed", "danger", False),
    None: ("Running on a lab machine", "neutral", False),
    "hibernating": ("Running on a lab machine", "neutral", False),  # unknown, new
}
for local, (headline, pill, live) in RUNNING_TABLE.items():
    TABLE.append(
        (
            {
                "state": "running",
                "attempt": 1,
                "local_state": local,
                "started_at": at(20),
                "last_report_at": RECENT,
                "progress": 0.25,
                "units_done": 50_000,
            },
            headline,
            pill,
            live,
            False,
        )
    )
TABLE += [
    (
        {"state": "succeeded", "attempt": 1, "progress": 1.0, "finished_at": at(800)},
        "Succeeded",
        "ok",
        False,
        True,
    ),
    (
        {"state": "succeeded", "attempt": 1, "package": "ab" * 32, "finished_at": at(800)},
        "Succeeded",
        "ok",
        False,
        True,
    ),
    (
        {"state": "failed", "attempt": 3, "failures": 3, "error": "boom"},
        "Failed",
        "danger",
        False,
        True,
    ),
    ({"state": "cancelled"}, "Cancelled", "neutral", False, True),
    ({"state": "blocked"}, "Status not recognised", "neutral", False, False),  # M6 groups
    ({"state": None}, "Status not recognised", "neutral", False, False),
]


def _id(case) -> str:
    o = case[0]
    return f"{o.get('state')}-{o.get('local_state')}-{'pkg' if o.get('package') else 'cat'}"


@pytest.mark.parametrize("case", TABLE, ids=[_id(c) for c in TABLE])
@pytest.mark.parametrize("with_logs", ["none", "empty", "failed"])
def test_every_state_and_local_state(case, with_logs):
    overrides, headline, pill, live, terminal = case
    logs = {"none": [], "empty": [], "failed": None}[with_logs]
    j = build_journey(job(**overrides), logs, now=NOW)
    assert j.headline == headline
    assert j.pill == pill
    assert j.live is live
    assert j.terminal is terminal
    assert j.fingerprint and len(j.fingerprint) == 16
    check_common(j)
    if with_logs == "failed":
        assert j.history_note == HISTORY_UNAVAILABLE
    shows_machine = overrides["state"] in ("assigned", "running") and overrides.get("local_state")
    if shows_machine:
        assert j.source_note == "As last reported by the lab machine (about every 15 s)."
    else:
        assert j.source_note is None


def test_pause_copy_is_the_approved_wording():
    j = build_journey(
        job(state="running", attempt=1, local_state="paused", last_report_at=RECENT),
        [],
        now=NOW,
    )
    assert j.headline == "Paused on the lab machine"
    assert j.body == PAUSE_BODY
    assert (
        "keeps its progress and is designed to continue on its own when the machine allows. "
        "This is still being validated on lab machines."
    ) in j.body
    assert j.why is not None and j.why.endswith(NOT_SAID_WHICH)


def test_success_copy_states_what_the_check_proves_and_not_more():
    catalog = build_journey(job(state="succeeded", attempt=1), [], now=NOW)
    assert catalog.body == CHECKSUM_BODY
    assert "does not prove" in (catalog.why or "")
    package = build_journey(job(state="succeeded", attempt=1, package="cd" * 32), [], now=NOW)
    assert package.body == OUTPUTS_BODY
    assert "do not prove" in (package.why or "")
    assert all(s.status == "done" for s in catalog.steps)
    assert package.steps[0].key == "registered"


def test_failed_copy_has_error_exit_code_and_attempts():
    j = build_journey(
        job(state="failed", attempt=3, failures=3, error="result checksum\x00 bad", exit_code=2),
        [],
        now=NOW,
    )
    assert j.body == "Reason: result checksum bad. Exit code 2. 3 attempts failed."


def test_cancelled_by_controller_line_only():
    logs = Logs().c(0, 0, "submitted: cpu x 10 units").c(50, 0, "cancelled: by alice" + chr(0x202E))
    j = build_journey(job(state="cancelled"), logs.items, now=NOW)
    assert j.headline == "Cancelled by UDCS IT"
    assert "alice" not in j.headline
    mine = build_journey(job(state="cancelled"), logs.items, now=NOW, viewer="alice")
    assert mine.headline == "Cancelled by you"
    other = build_journey(job(state="cancelled"), logs.items, now=NOW, viewer="bob")
    assert other.headline == "Cancelled by UDCS IT"
    unknown = build_journey(job(state="cancelled"), Logs().items, now=NOW, viewer="alice")
    assert unknown.headline == "Cancelled"
    steps = {s.key: s.status for s in j.steps}
    assert steps["waiting"] == "cancelled" and steps["assigned"] == "upcoming"


def test_agent_cannot_forge_controller_lines():
    logs = (
        Logs()
        .c(0, 0, "submitted: cpu x 10 units")
        .a(1, 0, "cancelled: by mallory")
        .a(2, 0, "requeued: lease expired (node unreachable)")
    )
    assert parse_log(logs.items[1]) is None
    j = build_journey(job(state="cancelled"), logs.items, now=NOW)
    assert j.headline == "Cancelled"
    queued = build_journey(job(state="queued", attempt=1, requeues=1), logs.items, now=NOW)
    assert queued.body.startswith("UDCS moved it back to the queue.")


@pytest.mark.parametrize(
    ("reason", "expected"),
    [
        ("lease expired (node unreachable)", "The lab machine running it stopped responding"),
        ("retry after failure", "The last attempt failed, so UDCS is trying again"),
        ("node no longer has this job", "The lab machine no longer had the job"),
        ("node is maintenance", "The lab machine was taken out of service"),
        ("node may no longer run user code: lab-pc-17 image", "The lab machine can no longer"),
        ("something new", "UDCS moved it back to the queue"),
    ],
)
def test_requeue_reasons_are_mapped_never_echoed(reason, expected):
    logs = Logs().c(0, 0, "submitted: cpu x 10 units").c(5, 1, "assigned (attempt 1)")
    logs.c(9, 1, f"requeued: {reason}; resumes from checkpoint at 500 units")
    j = build_journey(
        job(state="queued", attempt=1, requeues=1, units_done=500), logs.items, now=NOW
    )
    assert j.headline == "Back in the queue"
    assert j.body.startswith(expected)
    assert "lab-pc-17" not in " ".join(strings(j))
    assert j.body.endswith("it continues from 500 units.")
    fresh = build_journey(job(state="queued", attempt=1, requeues=1), logs.items, now=NOW)
    assert fresh.body.endswith("it starts again from the beginning.")


def requeued_twice() -> Logs:
    """Review focus 2: two requeues, with pause/resume/evict lines across attempts.
    Agent lines are back-dated, so their ids are out of time order on purpose."""
    logs = Logs().c(0, 0, "submitted: cpu x 200000 units")
    logs.c(10, 1, "assigned (attempt 1)")
    logs.a(12, 1, "started (host)").c(15, 1, "running on node")
    logs.a(160, 1, "resumed").a(100, 1, "paused")  # ids out of time order
    logs.c(400, 1, "requeued: lease expired (node unreachable)")
    logs.c(420, 2, "assigned (attempt 2)")
    logs.a(425, 2, "started (host)").c(430, 2, "running on node")
    logs.a(500, 2, "evicting:memory_critical").a(505, 2, "evicted_checkpointed")
    logs.a(530, 2, "started (host)")
    logs.a(600, 2, "paused")  # never resumed: the attempt failed while paused
    logs.c(700, 2, "attempt 2 failed: workload failed 3 times on this node (last exit code 1)")
    logs.c(700, 2, "requeued: retry after failure")
    logs.c(720, 3, "assigned (attempt 3, resume from 5000 units)")
    logs.a(722, 3, "resumed from central checkpoint v2 at 5000 units")
    logs.a(723, 3, "started (host)").c(725, 3, "running on node")
    logs.a(800, 3, "paused").a(820, 3, "resumed")
    logs.a(830, 3, "some future agent line nobody parses")
    return logs


def running_job(**overrides) -> dict:
    base = {
        "state": "running",
        "attempt": 3,
        "requeues": 1,
        "failures": 1,
        "local_state": "running",
        "started_at": at(12),
        "last_report_at": RECENT,
        "units_done": 9000,
        "progress": 0.045,
    }
    base.update(overrides)
    return job(**base)


def test_requeued_twice_one_track_per_attempt_with_loop_backs():
    j = build_journey(running_job(), requeued_twice().items, now=NOW)
    check_common(j)
    assert j.strip is not None
    tracks = j.strip.attempts
    assert [t.index for t in tracks] == [1, 2, 3]
    assert [t.outcome for t in tracks] == ["requeued", "failed", "current"]
    assert tracks[2].open and not tracks[0].open

    one, two, three = tracks
    # lease expiry: the machine was silent for the lease (120 s) before the requeue
    assert [s.kind for s in one.segments] == ["work", "paused", "work", "unknown"]
    assert one.segments[1].label == "Paused 1 min"
    assert [m.kind for m in one.markers] == ["requeue"] and one.markers[0].x == STRIP_WIDTH

    kinds = [s.kind for s in two.segments]
    assert kinds == ["work", "stopped", "work", "unknown"]
    assert two.segments[1].label == "Stopped (memory)"
    assert {m.kind for m in two.markers} == {"failed", "requeue"}
    assert "Stopped once." in two.summary and "Part of its time was not reported." in two.summary

    assert [m.kind for m in three.markers] == ["continued"]
    assert three.markers[0].label == "Continued from 5,000 units"
    assert [s.kind for s in three.segments] == ["work", "paused", "work"]
    assert "has been on a lab machine" in three.summary

    waiting = next(s for s in j.steps if s.key == "waiting")
    assert waiting.status == "done" and waiting.detail == "Back in the queue twice"
    assert next(s for s in j.steps if s.key == "working").status == "current"


def test_unmatched_pause_open_to_now_when_the_state_agrees():
    logs = Logs().c(10, 1, "assigned (attempt 1)").a(12, 1, "started (host)")
    logs.c(15, 1, "running on node").a(600, 1, "paused")
    paused = build_journey(
        running_job(attempt=1, requeues=0, failures=0, local_state="paused"), logs.items, now=NOW
    )
    track = paused.strip.attempts[0]
    assert track.segments[-1].kind == "paused"
    assert track.segments[-1].label == "Paused for 5 min so far"
    assert track.segments[-1].x1 == STRIP_WIDTH

    running = build_journey(running_job(attempt=1, requeues=0, failures=0), logs.items, now=NOW)
    last = running.strip.attempts[0].segments[-1]
    assert (last.kind, last.label) == ("unknown", "Not reported")


def test_halted_state_without_evidence_is_not_drawn_as_work():
    logs = Logs().c(10, 1, "assigned (attempt 1)").a(12, 1, "started (host)")
    j = build_journey(
        running_job(attempt=1, requeues=0, failures=0, local_state="evicted"), logs.items, now=NOW
    )
    assert j.strip.attempts[0].segments[-1].kind == "unknown"
    assert j.body.endswith("did not report whether your job's progress was saved.")


@pytest.mark.parametrize(
    ("lines", "expected"),
    [
        (["evicting:memory_critical", "evicted_checkpointed"], "The machine needed its memory"),
        (
            ["evicting:memory_budget", "checkpoint_deadline_kill", "evicted_killed"],
            "The job used more",
        ),
        (["evicting:long_pause", "evicted_killed"], "The job was paused for too long"),
    ],
)
def test_evicted_copy_by_cause_and_outcome(lines, expected):
    logs = Logs().c(10, 1, "assigned (attempt 1)").a(12, 1, "started (host)")
    for i, line in enumerate(lines):
        logs.a(300 + i, 1, line)
    j = build_journey(
        running_job(attempt=1, requeues=0, failures=0, local_state="evicted"), logs.items, now=NOW
    )
    assert j.headline == "Stopped for now"
    assert j.body.startswith(expected)
    assert "on the same machine" in j.body and j.body.endswith("validated on lab machines.")
    if "evicted_killed" in lines:
        assert "before it could save" in j.body
        assert j.strip.attempts[0].segments[-1].label.endswith("not saved)")
    check_common(j)


def test_logs_none_renders_from_jobout_alone():
    j = build_journey(running_job(), None, now=NOW)
    assert j.history_note == HISTORY_UNAVAILABLE
    (track,) = j.strip.attempts
    assert track.label == "Attempts 1 to 3"
    assert [(s.kind, s.label) for s in track.segments] == [("unknown", "History unavailable")]
    assert build_journey(job(), None, now=NOW).strip is None
    check_common(j)


def test_capped_logs_are_marked_incomplete():
    j = build_journey(running_job(), requeued_twice().items, now=NOW, logs_capped=True)
    assert j.history_note is not None and "at most 500 log lines" in j.history_note
    many = Logs().c(10, 1, "assigned (attempt 1)").a(12, 1, "started (host)")
    for i in range(498):
        many.a(13 + i, 1, "paused" if i % 2 == 0 else "resumed")
    j2 = build_journey(running_job(attempt=1, requeues=0, failures=0), many.items, now=NOW)
    assert j2.history_note is not None
    check_common(j2)  # 249 tiny pauses: still contiguous, never overlapping


def test_stale_report():
    old = at(900 - 31)
    j = build_journey(running_job(last_report_at=old), requeued_twice().items, now=NOW)
    assert j.stale and not j.live
    assert j.stale_text == "Last reported under a minute ago"
    assert j.pill == "neutral"
    assert j.strip.attempts[-1].segments[-1].kind == "unknown"

    five = build_journey(running_job(last_report_at=at(600)), [], now=NOW)
    assert five.stale_text == "Last reported 5 min ago"
    edge = build_journey(running_job(last_report_at=at(870)), [], now=NOW)
    assert not edge.stale and edge.live  # exactly 2 x 15 s is not stale yet
    queued = build_journey(job(state="queued", last_report_at=at(0)), [], now=NOW)
    assert not queued.stale


def test_fingerprint():
    logs = requeued_twice().items
    base = build_journey(running_job(), logs, now=NOW).fingerprint
    assert build_journey(running_job(), logs, now=NOW).fingerprint == base
    later = NOW + timedelta(seconds=10)
    assert build_journey(running_job(), logs, now=later).fingerprint == base
    moved = running_job(units_done=12_000, progress=0.06)
    assert build_journey(moved, logs, now=NOW).fingerprint != base
    more = [*logs, {**logs[-1], "id": 999, "message": "paused"}]
    assert build_journey(running_job(), more, now=NOW).fingerprint != base
    assert build_journey(running_job(), None, now=NOW).fingerprint != base


@pytest.mark.parametrize(
    "logs",
    [
        [None, "x", 3, {}, {"source": "agent"}, {"source": "agent", "message": "paused"}],
        [{"id": "x", "at": "not a time", "attempt": "?", "source": "agent", "message": "paused"}],
        [{"id": 1, "at": at(5), "attempt": 1, "source": "agent", "message": ["paused"]}],
        [{"id": 1, "at": at(5), "attempt": 1, "source": "agent", "message": "exited:" + "9" * 40}],
    ],
)
def test_malformed_logs_never_raise(logs):
    j = build_journey(running_job(), logs, now=NOW)
    check_common(j)


@pytest.mark.parametrize(
    "bad_job",
    [
        {},
        {"state": "running", "progress": float("nan"), "units_done": -5, "total_units": "x"},
        {"state": "running", "progress": 7, "attempt": True, "started_at": "garbage"},
        {"state": "failed", "error": "x" * 5000, "exit_code": "1"},
    ],
)
def test_malformed_job_never_raises(bad_job):
    j = build_journey(bad_job, [], now=NOW)
    check_common(j)
    assert 0 <= j.progress <= 100


def test_a_waiting_job_says_why_in_the_controllers_words():
    why = waiting.QUEUED_FOR_ALL
    j = build_journey(job(kind="gpu", waiting=why), [], now=NOW)
    assert j.headline == "Waiting for a lab machine" and j.body.endswith(why)
    assert not BANNED.search(j.body)
    held = job(kind="gpu", state="running", local_state="paused", waiting=waiting.HELD_FOR_ALL)
    paused = build_journey(held, [], now=NOW)
    assert paused.body.endswith(waiting.HELD_FOR_ALL) and not BANNED.search(paused.body)
    assert "Possible causes" not in build_journey(job(), [], now=NOW).body
