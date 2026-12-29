"""The job journey: steps, copy, staleness and the work strip, from `JobOut` and its logs.

Honesty rules (spec §1) this module enforces:

* H1/H2: a pause names the mechanism, never a person. The pause copy is the
  founder-approved wording (plan "Global constraints"), with no timing promise.
* H3/H4: success copy says what the check proves and, in `why`, what it does not.
* H5: steps and strip segments exist only for evidence the API reports. Throttling is
  never drawn in history (it is not logged); it is only the current state.
* H6: history comes only from logs; capped or missing logs are said so.
* H7: every lab-machine state carries "as last reported by the lab machine".
* H8: `live` (cyan and motion) only for a reported running/throttled/checkpointing
  state that is not stale. No interpolation: the strip ends at the evidence.
* H10: nothing here reads `node_id`; log text is mapped to fixed copy, never echoed.

Trust boundary: log lines with `source == "agent"` are text supplied by a lab machine.
A controller-phrased line ("requeued: ...", "cancelled: by ...") counts only when its
source is "controller", so a node cannot forge the job's lifecycle in the journey.
Unrecognised lines are ignored here (the log viewer still shows them).
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from udcs_web_common.viewmodels.format import (
    as_float,
    as_int,
    clean_text,
    format_count,
    format_duration,
    parse_time,
    redact_paths,
)

QUEUED = "queued"
ASSIGNED = "assigned"
RUNNING = "running"
SUCCEEDED = "succeeded"
FAILED = "failed"
CANCELLED = "cancelled"
ACTIVE_STATES = frozenset({ASSIGNED, RUNNING})
TERMINAL_STATES = frozenset({SUCCEEDED, FAILED, CANCELLED})
KNOWN_STATES = ACTIVE_STATES | TERMINAL_STATES | {QUEUED}

LIVE_LOCAL_STATES = frozenset({"running", "throttled", "checkpointing"})
KNOWN_LOCAL_STATES = frozenset(
    {
        "staging",
        "uploading",
        "waiting",
        "running",
        "throttled",
        "paused",
        "checkpointing",
        "evicted",
        "completed",
        "failed",
    }
)
# Current states that say "not working now": a strip with no event explaining them
# ends in a "Not reported" stretch rather than pretending the work went on.
_HALTED_LOCAL_STATES = frozenset({"paused", "waiting", "evicted"})

LOG_LINES_MAX = 500  # controller setting job_log_lines_max (default)
STRIP_WIDTH = 1000
MIN_INTERRUPTION_WIDTH = 6  # strip units: a 1 s pause in a 3 h run stays visible
# Controller default job_lease_seconds: a lease-expiry requeue means the machine was
# silent for at least this long, so that stretch is drawn as not reported.
LEASE_SECONDS = 120

STEP_STATUSES = ("done", "current", "upcoming", "failed", "cancelled")
SEGMENT_KINDS = ("work", "paused", "stopped", "unknown")
MARKER_KINDS = ("continued", "failed", "requeue", "succeeded", "cancelled")

VALIDATION_NOTE = "This is still being validated on lab machines."
PAUSE_HEADLINE = "Paused on the lab machine"
PAUSE_BODY = (
    "The machine's safety rules require UDCS to pause right now. Your job keeps its "
    "progress and is designed to continue on its own when the machine allows. " + VALIDATION_NOTE
)
NOT_SAID_WHICH = "UDCS does not report which one applied to your job."
PAUSE_WHY = (
    "A lab machine pauses UDCS work when any of these apply: the computer is in use "
    "locally, it is short of memory or other resources, it is in a maintenance window, "
    "a presentation or full-screen app is running, or an emergency pause is on. " + NOT_SAID_WHICH
)
HOLD_WHY = (
    "A lab machine holds UDCS work when any of these apply: the computer is in use "
    "locally, it is short of memory or other resources, it is in a maintenance window, "
    "a presentation or full-screen app is running, an emergency pause is on, or it is "
    "waiting before restarting the job after a stop. " + NOT_SAID_WHICH
)
THROTTLE_WHY = (
    "Under its safety rules a lab machine limits UDCS's share of the processor, for "
    "example while the computer is in use locally, while it has only recently become "
    "idle, or while it is busy with other work. " + NOT_SAID_WHICH
)
CHECKSUM_BODY = "Checksum matched: every unit accounted for once."
CHECKSUM_WHY = (
    "The checksum shows that every unit was counted exactly once, with none lost or "
    "repeated. It does not prove that the work itself was computed correctly."
)
OUTPUTS_BODY = "Files match their recorded SHA-256 fingerprints."
OUTPUTS_WHY = (
    "The fingerprints show that the files are exactly the ones the lab machine recorded "
    "when the job finished. They do not prove that the results are correct."
)
GAPS_FOOTNOTE = "The lab machine's events can have gaps."
LEASE_FOOTNOTE = (
    "If a lab machine stops responding, UDCS notices within about 2 minutes and puts the "
    "job back in the queue."
)
HISTORY_UNAVAILABLE = "History unavailable right now. The status above is still current."
HISTORY_CAPPED = (
    "History is incomplete: UDCS keeps at most {n} log lines per job and this job reached "
    "that limit."
)


# -- data shapes -----------------------------------------------------------------------------


@dataclass(frozen=True)
class Step:
    key: str
    label: str
    status: str  # one of STEP_STATUSES
    detail: str | None = None


@dataclass(frozen=True)
class Segment:
    kind: str  # one of SEGMENT_KINDS
    x0: int  # 0..STRIP_WIDTH, x0 < x1, contiguous with the previous segment
    x1: int
    label: str


@dataclass(frozen=True)
class Marker:
    kind: str  # one of MARKER_KINDS
    x: int  # 0..STRIP_WIDTH
    label: str


@dataclass(frozen=True)
class AttemptTrack:
    index: int  # the attempt number (1-based)
    segments: list[Segment]
    markers: list[Marker]
    label: str = ""
    outcome: str = ""  # requeued | failed | succeeded | cancelled | current | not_reported
    duration_text: str = ""
    summary: str = ""  # the text alternative for this track
    open: bool = False  # the track ends at "now" (the attempt is still going)


@dataclass(frozen=True)
class WorkStrip:
    attempts: list[AttemptTrack]


@dataclass(frozen=True)
class Pill:
    key: str  # CSS state: ok | held | protected | danger | work | neutral
    label: str
    icon: str  # sprite id without the "i-" prefix


@dataclass(frozen=True)
class Journey:
    steps: list[Step]
    headline: str
    body: str
    why: str | None
    pill: str
    live: bool
    stale: bool
    stale_text: str | None
    terminal: bool
    strip: WorkStrip | None
    history_note: str | None
    fingerprint: str
    pill_label: str = ""
    pill_icon: str = ""
    source_note: str | None = None  # H7, set whenever a lab-machine state is shown
    progress: int = 0  # 0..100, floor of the reported progress (100 once succeeded)
    units_text: str | None = None  # catalog jobs: "120,000 of 200,000 units"
    footnotes: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class LogEvent:
    """A recognised log line. Only these feed the journey; others are ignored."""

    id: int
    at: datetime
    attempt: int
    source: str  # "controller" | "agent"
    kind: str
    number: int | None = None  # attempt number, exit code or checkpoint version
    units: int | None = None
    text: str = ""  # reason, eviction cause or username, cleaned


# -- log parsing -----------------------------------------------------------------------------

_CONTROLLER_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("submitted", re.compile(r"submitted: .+", re.S)),
    ("assigned", re.compile(r"assigned \(attempt (?P<n>\d+)(?:, resume from (?P<u>\d+) units)?\)")),
    ("running", re.compile(r"running on node")),
    ("succeeded", re.compile(r"succeeded: .+", re.S)),
    ("attempt_failed", re.compile(r"attempt (?P<n>\d+) failed: (?P<t>.*)", re.S)),
    ("failed", re.compile(r"failed: (?P<t>.*)", re.S)),
    (
        "requeued",
        re.compile(r"requeued: (?P<t>.*?)(?:; resumes from checkpoint at (?P<u>\d+) units)?", re.S),
    ),
    ("cancelled", re.compile(r"cancelled: (?:by (?P<t>.+)|.*)", re.S)),
)
_AGENT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("started", re.compile(r"started \([a-z ,]+\)")),
    ("paused", re.compile(r"paused")),
    ("resumed", re.compile(r"resumed")),
    ("evicting", re.compile(r"evicting:(?P<t>[a-z_]+)")),
    ("deadline_kill", re.compile(r"checkpoint_deadline_kill")),
    ("evicted_checkpointed", re.compile(r"evicted_checkpointed")),
    ("evicted_killed", re.compile(r"evicted_killed")),
    ("completed", re.compile(r"completed")),
    ("exited", re.compile(r"exited:(?P<n>-?\d+)")),
    ("continued", re.compile(r"resumed from central checkpoint v(?P<n>\d+) at (?P<u>\d+) units")),
    ("start_failed", re.compile(r"(?:start_failed|isolation_unavailable): .*", re.S)),
)
_PATTERNS = {"controller": _CONTROLLER_PATTERNS, "agent": _AGENT_PATTERNS}
_END_KINDS = frozenset({"requeued", "attempt_failed", "failed", "succeeded", "cancelled"})


def _small_int(text: str | None) -> int | None:
    if text is None or len(text) > 18:  # beyond any real unit count, attempt or code
        return None
    return int(text)


def parse_log(entry: object) -> LogEvent | None:
    """A recognised event from one `JobLogOut` dict, or None (unknown, malformed)."""
    if not isinstance(entry, dict):
        return None
    source = entry.get("source")
    message = entry.get("message")
    at = parse_time(entry.get("at"))
    if source not in _PATTERNS or not isinstance(message, str) or at is None:
        return None
    for kind, pattern in _PATTERNS[source]:
        match = pattern.fullmatch(message)
        if match is None:
            continue
        groups = match.groupdict()
        return LogEvent(
            id=as_int(entry.get("id"), 0),
            at=at,
            attempt=as_int(entry.get("attempt"), 0),
            source=source,
            kind=kind,
            number=_small_int(groups.get("n")),
            units=_small_int(groups.get("u")),
            text=clean_text(groups.get("t"), 120),
        )
    return None


def parse_logs(logs: Iterable[object]) -> list[LogEvent]:
    """Recognised events in time order. Logs come ordered by id, but agent lines are
    back-dated to when they happened, so time order is what the strip needs."""
    events = [event for event in (parse_log(entry) for entry in logs) if event is not None]
    events.sort(key=lambda e: (e.at, e.id))
    return events


# -- job facts -------------------------------------------------------------------------------


@dataclass(frozen=True)
class JobFacts:
    state: str
    local_state: str | None
    is_package: bool
    total_units: int
    units_done: int
    progress: int
    attempt: int
    requeues: int
    failures: int
    started_at: datetime | None
    finished_at: datetime | None
    last_report_at: datetime | None
    error: str
    exit_code: int | None


def _text_field(job: dict, key: str) -> str:
    value = job.get(key)
    return value if isinstance(value, str) else ""


def job_facts(job: dict) -> JobFacts:
    state = _text_field(job, "state")
    local_state = _text_field(job, "local_state") or None
    total = max(0, as_int(job.get("total_units")))
    done = min(max(0, as_int(job.get("units_done"))), total) if total else 0
    fraction = min(1.0, max(0.0, as_float(job.get("progress"))))
    progress = 100 if state == SUCCEEDED else min(100, math.floor(fraction * 100 + 1e-9))
    exit_code = job.get("exit_code")
    return JobFacts(
        state=state,
        local_state=local_state,
        is_package=bool(job.get("package")),
        total_units=total,
        units_done=done,
        progress=progress,
        attempt=max(0, as_int(job.get("attempt"))),
        requeues=max(0, as_int(job.get("requeues"))),
        failures=max(0, as_int(job.get("failures"))),
        started_at=parse_time(job.get("started_at")),
        finished_at=parse_time(job.get("finished_at")),
        last_report_at=parse_time(job.get("last_report_at")),
        error=redact_paths(clean_text(job.get("error"), 300)),
        exit_code=as_int(exit_code) if isinstance(exit_code, int | float) else None,
    )


def report_staleness(
    state: str, last_report_at: datetime | None, now: datetime, report_interval_s: int = 15
) -> tuple[bool, str | None]:
    """(stale, "Last reported N min ago") for an assigned or running job whose last
    report is older than two report intervals; (False, None) otherwise.

    A job with no report yet (assigned, not started) is not stale: G4 is null until the
    first report, and the lease reaper requeues a silent assignment."""
    if state not in ACTIVE_STATES or last_report_at is None:
        return False, None
    age = (now - last_report_at).total_seconds()
    if age <= 2 * max(1, report_interval_s):
        return False, None
    minutes = int(age // 60)
    if minutes < 1:
        return True, "Last reported under a minute ago"
    if minutes < 60:
        return True, f"Last reported {minutes} min ago"
    if minutes < 24 * 60:
        return True, f"Last reported {minutes // 60} h ago"
    return True, f"Last reported {minutes // (24 * 60)} d ago"


# -- status pill -----------------------------------------------------------------------------

_LOCAL_PILLS = {
    "running": Pill("work", "Running", "player-play"),
    "throttled": Pill("work", "Reduced speed", "player-play"),
    "checkpointing": Pill("work", "Saving progress", "refresh"),
    "paused": Pill("held", "Paused", "player-pause"),
    "waiting": Pill("held", "On hold", "hourglass"),
    "evicted": Pill("protected", "Stopped for now", "alert-triangle"),
    "staging": Pill("neutral", "Preparing files", "package"),
    "uploading": Pill("neutral", "Sending outputs", "upload"),
    "completed": Pill("neutral", "Finishing", "checks"),
    "failed": Pill("danger", "Attempt failed", "alert-triangle"),
}
_STATE_PILLS = {
    QUEUED: Pill("neutral", "Queued", "hourglass"),
    ASSIGNED: Pill("neutral", "Assigned", "clock"),
    SUCCEEDED: Pill("ok", "Succeeded", "circle-check"),
    FAILED: Pill("danger", "Failed", "circle-x"),
    CANCELLED: Pill("neutral", "Cancelled", "x"),
}
_NOT_REPORTED_PILL = Pill("neutral", "Not reported", "info-circle")
_NOT_RECOGNISED_PILL = Pill("neutral", "Not recognised", "info-circle")


def status_pill(state: str, local_state: str | None, *, stale: bool = False) -> Pill:
    """The pill for a job. Cyan ("work") only for a live, non-stale reported state."""
    if state == RUNNING:
        if local_state is None:
            pill = _NOT_REPORTED_PILL
        else:
            pill = _LOCAL_PILLS.get(local_state, _NOT_RECOGNISED_PILL)
    elif state == ASSIGNED and local_state in ("waiting", "staging"):
        pill = _LOCAL_PILLS[local_state]
    else:
        pill = _STATE_PILLS.get(state, _NOT_RECOGNISED_PILL)
    if stale and pill.key == "work":
        pill = Pill("neutral", pill.label, pill.icon)
    return pill


def is_live(state: str, local_state: str | None, *, stale: bool) -> bool:
    return state == RUNNING and local_state in LIVE_LOCAL_STATES and not stale


# -- steps -----------------------------------------------------------------------------------

_STEP_LABELS = {
    "registered": "Project registered",
    "submitted": "Submitted",
    "waiting": "Waiting for a machine",
    "assigned": "Assigned",
    "preparing": "Preparing files",
    "working": "Working",
    "uploading": "Sending outputs",
    "result": "Result",
}
_CATALOG_STEPS = ("submitted", "waiting", "assigned", "working", "result")
_PACKAGE_STEPS = (
    "registered",
    "submitted",
    "waiting",
    "assigned",
    "preparing",
    "working",
    "uploading",
    "result",
)
_PHASE_OF_EVENT = {
    "submitted": "waiting",
    "requeued": "waiting",
    "attempt_failed": "waiting",
    "assigned": "assigned",
    "running": "working",
    "started": "working",
    "completed": "working",
}


def _working_step(f: JobFacts) -> str:
    if f.is_package and f.local_state == "staging":
        return "preparing"
    if f.is_package and f.local_state == "uploading":
        return "uploading"
    return "working"


def _reached_step(f: JobFacts, events: list[LogEvent] | None) -> str:
    """The furthest step a failed or cancelled job had reached when it ended."""
    phase = None
    if events:
        for event in events:
            if event.kind in ("failed", "succeeded", "cancelled"):
                break
            phase = _PHASE_OF_EVENT.get(event.kind, phase)
    if phase is None:
        phase = "working" if f.started_at else ("assigned" if f.attempt else "waiting")
    return _working_step(f) if phase == "working" else phase


def _times(n: int) -> str:
    return "once" if n == 1 else ("twice" if n == 2 else f"{n} times")


def _steps(f: JobFacts, events: list[LogEvent] | None) -> list[Step]:
    keys = _PACKAGE_STEPS if f.is_package else _CATALOG_STEPS
    current: str | None
    status = "current"
    if f.state == QUEUED:
        current = "waiting"
    elif f.state == ASSIGNED:
        current = "preparing" if (f.is_package and f.local_state == "staging") else "assigned"
    elif f.state == RUNNING:
        current = _working_step(f)
    elif f.state == SUCCEEDED:
        current, status = "result", "done"
    elif f.state in (FAILED, CANCELLED):
        current, status = _reached_step(f, events), f.state
    else:
        current = None

    if events is not None:
        requeued = sum(1 for e in events if e.kind == "requeued")
    else:
        requeued = f.requeues
    details = {
        "waiting": f"Back in the queue {_times(requeued)}" if requeued else None,
        "assigned": f"Attempt {f.attempt}" if f.attempt else None,
        "working": f"{f.progress}%" if not f.is_package and f.state == RUNNING else None,
    }
    position = keys.index(current) if current in keys else -1
    steps = []
    for index, key in enumerate(keys):
        if current is None:
            step_status = "done" if key in ("registered", "submitted") else "upcoming"
        elif index < position:
            step_status = "done"
        elif index == position:
            step_status = status
        else:
            step_status = "upcoming"
        detail = details.get(key) if step_status != "upcoming" else None
        steps.append(Step(key, _STEP_LABELS[key], step_status, detail))
    return steps


# -- copy ------------------------------------------------------------------------------------

_REQUEUE_REASONS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"lease expired"), "The lab machine running it stopped responding"),
    (re.compile(r"retry after failure"), "The last attempt failed, so UDCS is trying again"),
    (re.compile(r"node no longer has this job"), "The lab machine no longer had the job"),
    (re.compile(r"node may no longer run user code"), "The lab machine can no longer run it"),
    (re.compile(r"node is "), "The lab machine was taken out of service"),
)
DEFAULT_REQUEUE_REASON = "UDCS moved it back to the queue"
_EVICTION_CAUSES = {
    "memory_critical": "The machine needed its memory back",
    "memory_budget": "The job used more memory than it asked for",
    "long_pause": "The job was paused for too long",
}
_STOP_LABELS = {
    "memory_critical": "Stopped (memory)",
    "memory_budget": "Stopped (memory)",
    "long_pause": "Stopped (long pause)",
}


def requeue_reason(text: str) -> str:
    """Plain-English reason for a "requeued: <reason>" line. Never echoes the raw text."""
    for pattern, reason in _REQUEUE_REASONS:
        if pattern.match(text):
            return reason
    return DEFAULT_REQUEUE_REASON


def _sentence(text: str) -> str:
    return text if text.endswith((".", "?", "\u2026")) else text + "."


def _last(
    events: list[LogEvent] | None, kinds: set[str], attempt: int | None = None
) -> LogEvent | None:
    for event in reversed(events or ()):
        if event.kind in kinds and (attempt is None or event.attempt == attempt):
            return event
    return None


def _eviction(events: list[LogEvent] | None, attempt: int) -> tuple[str | None, str | None]:
    """(cause, outcome) of the latest eviction in this attempt. The outcome is
    "checkpointed", "killed" or None (still saving, or not reported)."""
    evicting = _last(events, {"evicting"}, attempt)
    if evicting is None:
        return None, None
    outcome = None
    for event in events or ():
        if event.attempt != attempt or (event.at, event.id) < (evicting.at, evicting.id):
            continue
        if event.kind == "evicted_checkpointed" and outcome is None:
            outcome = "checkpointed"
        elif event.kind in ("evicted_killed", "deadline_kill"):
            outcome = "killed"
    return evicting.text, outcome


def _evicted_copy(f: JobFacts, events: list[LogEvent] | None) -> str:
    cause, outcome = _eviction(events, f.attempt)
    reason = _EVICTION_CAUSES.get(cause or "", "The lab machine stopped the job")
    if outcome == "checkpointed":
        return (
            f"{reason}, so your job saved its progress and stopped. It is designed to "
            "restart from there on the same machine. " + VALIDATION_NOTE
        )
    if outcome == "killed":
        return (
            f"{reason}, and it stopped before it could save. It is designed to restart on "
            "the same machine from its last saved progress, or from the beginning if none "
            "was saved. " + VALIDATION_NOTE
        )
    return (
        "The lab machine stopped the job for now. It did not report whether your job's "
        "progress was saved."
    )


def _running_copy(f: JobFacts, events: list[LogEvent] | None) -> tuple[str, str, str | None]:
    local = f.local_state
    if local is None:
        return (
            "Running on a lab machine",
            "The lab machine has not reported what the job is doing yet.",
            None,
        )
    if local == "running":
        if f.is_package:
            return "Running on a lab machine", "Your project is running.", None
        done, total = format_count(f.units_done), format_count(f.total_units)
        return "Running on a lab machine", f"{done} of {total} units done ({f.progress}%).", None
    if local == "throttled":
        return (
            "Running at reduced speed",
            "The lab machine is limiting how much processor time UDCS can use right now.",
            THROTTLE_WHY,
        )
    if local == "paused":
        return PAUSE_HEADLINE, PAUSE_BODY, PAUSE_WHY
    if local == "waiting":
        return (
            "On hold on the lab machine",
            "The lab machine has your job, but its safety rules don't allow this kind of "
            "work to run right now. Your job keeps its progress and is designed to start "
            "or continue on its own when the machine allows. " + VALIDATION_NOTE,
            HOLD_WHY,
        )
    if local == "checkpointing":
        cause, _ = _eviction(events, f.attempt)
        if cause is not None:
            reason = _EVICTION_CAUSES.get(cause, "The lab machine is stopping the job")
            body = f"{reason}, so the lab machine is saving your job's progress before stopping it."
            return "Saving progress", body, None
        return "Saving progress", "The lab machine is saving your job's progress.", None
    if local == "evicted":
        return "Stopped for now", _evicted_copy(f, events), None
    fixed = {
        "staging": (
            "Preparing files",
            "The lab machine is fetching and checking your project's files.",
        ),
        "uploading": (
            "Sending outputs",
            "Your project has finished running and the lab machine is sending its outputs.",
        ),
        "completed": (
            "Finishing",
            "The lab machine reports the work is done. UDCS is checking the result.",
        ),
        "failed": (
            "Attempt failed",
            "This attempt failed on the lab machine. UDCS decides whether to try again.",
        ),
    }
    headline, body = fixed.get(
        local,
        (
            "Running on a lab machine",
            "The lab machine reported a state this portal does not recognise yet.",
        ),
    )
    return headline, body, None


def cancelled_text(who: str, viewer: str | None) -> str:
    """Who cancelled, without revealing another account's name (an admin's, say)."""
    if not who:
        return "Cancelled"
    if viewer and who.casefold() == viewer.casefold():
        return "Cancelled by you"
    return "Cancelled by UDCS IT"


def _copy(
    f: JobFacts, events: list[LogEvent] | None, viewer: str | None = None
) -> tuple[str, str, str | None]:
    if f.state == QUEUED:
        if f.attempt == 0 and f.requeues == 0 and f.failures == 0:
            return (
                "Waiting for a lab machine",
                "Your job is in the queue. It starts when a lab machine has room for it.",
                None,
            )
        last = _last(events, {"requeued"})
        reason = requeue_reason(last.text) if last is not None else DEFAULT_REQUEUE_REASON
        if f.units_done > 0 and not f.is_package:
            after = f"it continues from {format_count(f.units_done)} units"
        else:
            after = "it starts again from the beginning"
        return "Back in the queue", f"{reason}. When a lab machine picks it up, {after}.", None
    if f.state == ASSIGNED:
        if f.local_state in ("waiting", "staging"):
            return _running_copy(f, events)
        body = "A lab machine has accepted the job and is getting ready to start it."
        assigned = _last(events, {"assigned"}, f.attempt)
        if assigned is not None and assigned.units and not f.is_package:
            body += f" It is set to continue from {format_count(assigned.units)} units."
        return "Assigned to a lab machine", body, None
    if f.state == RUNNING:
        return _running_copy(f, events)
    if f.state == SUCCEEDED:
        if f.is_package:
            return "Succeeded", OUTPUTS_BODY, OUTPUTS_WHY
        return "Succeeded", CHECKSUM_BODY, CHECKSUM_WHY
    if f.state == FAILED:
        parts = [f"Reason: {_sentence(f.error)}"] if f.error else ["UDCS did not record a reason."]
        if f.exit_code is not None:
            parts.append(f"Exit code {f.exit_code}.")
        if f.failures:
            parts.append(
                "1 attempt failed." if f.failures == 1 else f"{f.failures} attempts failed."
            )
        return "Failed", " ".join(parts), None
    if f.state == CANCELLED:
        cancelled = _last(events, {"cancelled"})
        who = clean_text(cancelled.text, 64) if cancelled is not None else ""
        return (
            cancelled_text(who, viewer),
            "The job was stopped before it finished. Partial progress is not kept.",
            None,
        )
    shown = clean_text(f.state, 40) or "none"
    return (
        "Status not recognised",
        "UDCS reports a job status that this portal does not recognise yet. The other "
        "details on this page are still current.",
        f"Reported status: {shown}",
    )


# -- work strip ------------------------------------------------------------------------------

_Piece = tuple[datetime, datetime, str, str]  # (from, to, segment kind, label)

_OUTCOME_OF_END = {
    "requeued": "requeued",
    "attempt_failed": "failed",
    "failed": "failed",
    "succeeded": "succeeded",
    "cancelled": "cancelled",
}
_END_MARKERS = {
    "requeued": ("requeue", "Back to the queue"),
    "failed": ("failed", "Failed"),
    "succeeded": ("succeeded", "Finished"),
    "cancelled": ("cancelled", "Cancelled"),
}
_OUTCOME_SENTENCE = {
    "requeued": "It went back to the queue.",
    "failed": "It failed.",
    "succeeded": "It finished.",
    "cancelled": "It was cancelled.",
    "current": "",
    "not_reported": "How it ended was not reported.",
}


def _seconds(a: datetime, b: datetime) -> float:
    return (b - a).total_seconds()


def _work(a: datetime, b: datetime) -> _Piece:
    return (a, b, "work", f"Working {format_duration(_seconds(a, b))}")


def _resolve(intervals: list[_Piece], start: datetime, end: datetime) -> list[_Piece]:
    """Clip to [start, end], drop empty ones, trim overlaps (the earlier one wins) and
    fill the gaps with work: a contiguous, non-overlapping cover of the track."""
    resolved: list[_Piece] = []
    cursor = start
    for a, b, kind, label in sorted(intervals, key=lambda i: (i[0], i[1])):
        a, b = max(a, cursor), min(b, end)
        if b <= a:
            continue
        if a > cursor:
            resolved.append(_work(cursor, a))
        resolved.append((a, b, kind, label))
        cursor = b
    if cursor < end:
        resolved.append(_work(cursor, end))
    return resolved


def _to_segments(pieces: list[_Piece], start: datetime, span: float) -> list[Segment]:
    """Integer x positions. Interruptions keep a minimum width so a short pause in a long
    run stays visible; boundaries only move monotonically, so nothing overlaps."""
    if span <= 0 or not pieces:
        return []
    xs = [0] + [
        min(STRIP_WIDTH, max(0, round(_seconds(start, p[1]) / span * STRIP_WIDTH))) for p in pieces
    ]
    xs[-1] = STRIP_WIDTH
    for i, piece in enumerate(pieces):
        if piece[2] != "work" and xs[i + 1] - xs[i] < MIN_INTERRUPTION_WIDTH:
            xs[i + 1] = min(STRIP_WIDTH, xs[i] + MIN_INTERRUPTION_WIDTH)
            for j in range(i + 2, len(xs)):
                xs[j] = max(xs[j], xs[j - 1])
    for i in range(len(pieces) - 1, -1, -1):  # pushed against the right edge: pull left
        if pieces[i][2] != "work" and xs[i + 1] - xs[i] < MIN_INTERRUPTION_WIDTH:
            xs[i] = max(0, xs[i + 1] - MIN_INTERRUPTION_WIDTH)
            for j in range(i - 1, -1, -1):
                xs[j] = min(xs[j], xs[j + 1])
    xs[0] = 0
    return [
        Segment(piece[2], xs[i], xs[i + 1], piece[3])
        for i, piece in enumerate(pieces)
        if xs[i + 1] > xs[i]
    ]


def _summary(
    index: int, duration: str, pieces: list[_Piece], outcome: str, continued: int | None
) -> str:
    if outcome == "current":
        parts = [f"Attempt {index} has been on a lab machine for {duration} so far."]
    else:
        parts = [f"Attempt {index} ran for {duration}."]
    if continued is not None:
        parts.append(f"It continued from {format_count(continued)} units.")
    paused = [p for p in pieces if p[2] == "paused"]
    if paused:
        total = sum(_seconds(p[0], p[1]) for p in paused)
        parts.append(f"Paused {_times(len(paused))}, {format_duration(total)} in total.")
    stopped = sum(1 for p in pieces if p[2] == "stopped")
    if stopped:
        parts.append(f"Stopped {_times(stopped)}.")
    if any(p[2] == "unknown" for p in pieces):
        parts.append("Part of its time was not reported.")
    if _OUTCOME_SENTENCE[outcome]:
        parts.append(_OUTCOME_SENTENCE[outcome])
    return " ".join(parts)


def _unstarted_track(index: int, end_event: LogEvent | None) -> AttemptTrack:
    outcome = _OUTCOME_OF_END[end_event.kind] if end_event is not None else "not_reported"
    markers = []
    if end_event is not None:
        kind, text = _END_MARKERS[outcome]
        markers.append(Marker(kind, STRIP_WIDTH, text))
    summary = f"Attempt {index} did not start on a lab machine. {_OUTCOME_SENTENCE[outcome]}"
    return AttemptTrack(index, [], markers, f"Attempt {index}", outcome, "", summary.strip())


def _track(
    index: int, evs: list[LogEvent], f: JobFacts, *, now: datetime, stale: bool
) -> AttemptTrack | None:
    is_current = index == f.attempt
    start_event = next((e for e in evs if e.kind in ("started", "running")), None)
    end_event = next((e for e in evs if e.kind in _END_KINDS), None)
    still_going = is_current and f.state in ACTIVE_STATES and end_event is None
    if start_event is None:
        if still_going or (is_current and end_event is None and f.state not in TERMINAL_STATES):
            return None  # assigned and not started yet: the steps say so
        return _unstarted_track(index, end_event)

    start = start_event.at
    if end_event is not None:
        end, outcome = end_event.at, _OUTCOME_OF_END[end_event.kind]
        evs = [
            e
            for e in evs
            if (e.at, e.id) <= (end_event.at, end_event.id)
            or (e.kind in _END_KINDS and e.at == end_event.at)
        ]
    elif still_going:
        end, outcome = now, "current"
    elif is_current and f.state in TERMINAL_STATES:
        end, outcome = f.finished_at or evs[-1].at, _OUTCOME_OF_END[f.state]
    else:
        end, outcome = evs[-1].at, "not_reported"
    end = max(end, start)
    span = _seconds(start, end)
    open_ = outcome == "current"
    # A stale open attempt: nothing after the last report is known.
    cutoff = end
    if open_ and stale and f.last_report_at is not None:
        cutoff = min(end, max(start, f.last_report_at))

    def x(moment: datetime) -> int:
        if span <= 0:
            return STRIP_WIDTH
        return min(STRIP_WIDTH, max(0, round(_seconds(start, moment) / span * STRIP_WIDTH)))

    intervals: list[_Piece] = []
    markers: list[Marker] = []
    pause_at: datetime | None = None
    stop: tuple[datetime, str] | None = None
    continued: int | None = None
    last_agent = start

    def close_pause(at: datetime, kind: str = "paused") -> None:
        nonlocal pause_at
        if pause_at is not None:
            label = f"Paused {format_duration(_seconds(pause_at, at))}"
            intervals.append((pause_at, at, kind, label if kind == "paused" else "Not reported"))
            pause_at = None

    for e in evs:
        if e.source == "agent":
            last_agent = max(last_agent, e.at)
        if e.kind == "paused":
            if pause_at is None and stop is None:
                pause_at = e.at
        elif e.kind == "resumed":
            close_pause(e.at)
        elif e.kind in ("evicting", "exited", "start_failed"):
            close_pause(e.at)  # a long pause ends in an eviction
            if stop is None:
                if e.kind == "evicting":
                    text = _STOP_LABELS.get(e.text, "Stopped")
                elif e.kind == "exited":
                    text = f"Stopped (exit code {e.number})"
                else:
                    text = "Stopped (could not start)"
                stop = (e.at, text)
        elif e.kind in ("evicted_killed", "deadline_kill"):
            if stop is not None and stop[1].endswith(")") and "not saved" not in stop[1]:
                stop = (stop[0], stop[1][:-1] + ", not saved)")
        elif e.kind == "started" and e is not start_event:
            if stop is not None:
                intervals.append((stop[0], e.at, "stopped", stop[1]))
                stop = None
            close_pause(e.at, "unknown")
        elif e.kind == "completed":
            close_pause(e.at, "unknown")
        elif e.kind == "continued":
            units = e.units or 0
            continued = min(units, f.total_units) if f.total_units else units
            label = f"Continued from {format_count(continued)} units"
            markers.append(Marker("continued", x(e.at), label))
        elif e.kind == "attempt_failed":
            markers.append(Marker("failed", x(e.at), f"Attempt {index} failed"))
        elif e.kind in _END_MARKERS:
            kind, text = _END_MARKERS[e.kind]
            markers.append(Marker(kind, x(e.at), text))

    # Unmatched pairs: open-ended to "now" only if the current state agrees.
    local = f.local_state if open_ else None
    if pause_at is not None:
        if local == "paused":
            label = f"Paused for {format_duration(_seconds(pause_at, cutoff))} so far"
            intervals.append((pause_at, cutoff, "paused", label))
        else:
            intervals.append((pause_at, cutoff, "unknown", "Not reported"))
    if stop is not None:
        agrees = local in ("checkpointing", "evicted", "waiting")
        kind, label = ("stopped", stop[1]) if agrees else ("unknown", "Not reported")
        intervals.append((stop[0], cutoff, kind, label))
    if pause_at is None and stop is None and local in _HALTED_LOCAL_STATES:
        intervals.append((min(last_agent, cutoff), cutoff, "unknown", "Not reported"))
    if cutoff < end:
        intervals.append((cutoff, end, "unknown", "Not reported"))
    if end_event is not None and end_event.kind == "requeued":
        if end_event.text.startswith("lease expired"):
            silent_from = max(start, end - timedelta(seconds=LEASE_SECONDS))
            intervals.append((silent_from, end, "unknown", "Not reported"))

    pieces = _resolve(intervals, start, end)
    duration = format_duration(span)
    return AttemptTrack(
        index=index,
        segments=_to_segments(pieces, start, span),
        markers=sorted(markers, key=lambda m: m.x),
        label=f"Attempt {index}",
        outcome=outcome,
        duration_text=duration,
        summary=_summary(index, duration, pieces, outcome, continued),
        open=open_,
    )


def _strip_without_history(f: JobFacts, now: datetime) -> WorkStrip | None:
    """Logs unavailable: one track from JobOut alone, all of it "History unavailable"."""
    if f.started_at is None:
        return None
    span = max(0.0, _seconds(f.started_at, f.finished_at or now))
    attempts = max(1, f.attempt)
    if f.state in TERMINAL_STATES:
        outcome = _OUTCOME_OF_END[f.state]
    else:
        outcome = "current" if f.state in ACTIVE_STATES else "not_reported"
    track = AttemptTrack(
        index=attempts,
        segments=[Segment("unknown", 0, STRIP_WIDTH, "History unavailable")] if span > 0 else [],
        markers=[],
        label="Attempt 1" if attempts == 1 else f"Attempts 1 to {attempts}",
        outcome=outcome,
        duration_text=format_duration(span),
        summary="History unavailable: UDCS could not load this job's events.",
        open=outcome == "current",
    )
    return WorkStrip(attempts=[track])


def _strip(
    f: JobFacts, events: list[LogEvent] | None, *, now: datetime, stale: bool
) -> WorkStrip | None:
    if events is None:
        return _strip_without_history(f, now)
    numbers = sorted({e.attempt for e in events if e.attempt >= 1})
    tracks = []
    for number in numbers:
        track = _track(number, [e for e in events if e.attempt == number], f, now=now, stale=stale)
        if track is not None:
            tracks.append(track)
    if tracks:
        return WorkStrip(attempts=tracks)
    # Logs loaded but none for any attempt although the job ran: treat as missing.
    return _strip_without_history(f, now) if not numbers else None


# -- the journey -----------------------------------------------------------------------------


def _fingerprint(f: JobFacts, logs: list | None, capped: bool, stale_text: str | None) -> str:
    """Changes whenever the reported data behind the view changes. Deliberately not the
    passage of time alone (the strip's "now" end, relative times, a new report that
    changes nothing): otherwise every poll of a running job would count as a change and
    the back-off would never grow."""
    log_ids = [as_int(e.get("id")) for e in logs if isinstance(e, dict)] if logs else []
    material = [
        f.state,
        f.local_state,
        f.units_done,
        f.progress,
        f.attempt,
        f.requeues,
        f.failures,
        f.error,
        f.exit_code,
        f.finished_at.isoformat() if f.finished_at else None,
        stale_text,
        logs is not None,
        len(log_ids),
        max(log_ids, default=0),
        capped,
    ]
    digest = hashlib.sha256(json.dumps(material, default=str).encode("utf-8"))
    return digest.hexdigest()[:16]


def build_journey(
    job: dict,
    logs: list[dict] | None,
    *,
    now: datetime,
    report_interval_s: int = 15,
    logs_capped: bool = False,
    viewer: str | None = None,
) -> Journey:
    """The journey for one job (`JobOut` as a dict). `logs=None` means the logs request
    failed. Unknown fields are ignored and unknown states give a "Not recognised"
    journey, so a newer controller never breaks the page."""
    f = job_facts(job if isinstance(job, dict) else {})
    events = parse_logs(logs) if logs is not None else None
    capped = logs_capped or (logs is not None and len(logs) >= LOG_LINES_MAX)
    interval = max(1, report_interval_s)
    stale, stale_text = report_staleness(f.state, f.last_report_at, now, interval)
    pill = status_pill(f.state, f.local_state, stale=stale)
    headline, body, why = _copy(f, events, viewer)
    waiting = clean_text(job.get("waiting"), 300) if isinstance(job, dict) else ""
    if waiting:  # the controller's own words: it decides what this account may see
        body = f"{body} {waiting}"

    if logs is None:
        history_note: str | None = HISTORY_UNAVAILABLE
    elif capped:
        history_note = HISTORY_CAPPED.format(n=LOG_LINES_MAX)
    else:
        history_note = None
    footnotes = []
    if f.attempt or f.state in ACTIVE_STATES:
        footnotes.append(GAPS_FOOTNOTE)
    if f.state in ACTIVE_STATES:
        footnotes.append(LEASE_FOOTNOTE)
    source_note = None
    if f.state in ACTIVE_STATES and f.local_state is not None:
        source_note = f"As last reported by the lab machine (about every {interval} s)."
    units_text = None
    if not f.is_package and f.total_units:
        units_text = f"{format_count(f.units_done)} of {format_count(f.total_units)} units"
    return Journey(
        steps=_steps(f, events),
        headline=headline,
        body=body,
        why=why,
        pill=pill.key,
        live=is_live(f.state, f.local_state, stale=stale),
        stale=stale,
        stale_text=stale_text,
        terminal=f.state in TERMINAL_STATES,
        strip=_strip(f, events, now=now, stale=stale),
        history_note=history_note,
        fingerprint=_fingerprint(f, logs, capped, stale_text),
        pill_label=pill.label,
        pill_icon=pill.icon,
        source_note=source_note,
        progress=f.progress,
        units_text=units_text,
        footnotes=footnotes,
    )
