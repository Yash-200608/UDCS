"""Job list rows and log viewer rows, from `JobOut` / `JobLogOut` dicts.

Plain data only; templates escape. Names and log text pass through `clean_text`, so
control and bidi characters can't break the table or reorder the page around them.
Node identity is never read (H10).
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime

from udcs_portal.viewmodels.journey import (
    SUCCEEDED,
    TERMINAL_STATES,
    job_facts,
    report_staleness,
    status_pill,
)
from udcs_web_common.viewmodels.format import (
    TimeText,
    as_int,
    clean_text,
    format_relative,
    format_time,
    parse_time,
    redact_paths,
)

NAME_MAX = 80
LOG_MESSAGE_MAX = 200  # the controller stores at most 200 characters per line

_KIND_LABELS = {"cpu": "CPU", "memory": "Memory", "disk": "Disk", "gpu": "GPU"}
_SOURCE_LABELS = {"controller": "UDCS", "agent": "Lab machine"}


@dataclass(frozen=True)
class JobRow:
    id: str
    name: str  # the job's name, or "Untitled {kind} job"
    named: bool  # False when `name` is the fallback (templates may dim it)
    kind: str  # the raw kind, cleaned ("cpu", ...); "" if missing
    kind_label: str  # "CPU", "Memory", "Disk", "GPU", or the cleaned raw value
    pill: str
    pill_label: str
    pill_icon: str
    progress: int  # 0..100
    created: str  # relative, "5 min ago"
    updated: str  # relative; the latest of finished, last report, started, created
    created_time: TimeText | None
    updated_time: TimeText | None
    href: str | None  # None when the id is not a UUID (never build a URL from junk)
    terminal: bool


def kind_label(kind: object) -> str:
    if isinstance(kind, str) and kind in _KIND_LABELS:
        return _KIND_LABELS[kind]
    text = clean_text(kind, 24)
    return text[:1].upper() + text[1:] if text else "Unknown"


def job_href(job_id: object) -> str | None:
    try:
        return f"/jobs/{uuid.UUID(str(job_id))}"
    except ValueError:
        return None


def job_row(job: dict, *, now: datetime, report_interval_s: int = 15) -> JobRow:
    f = job_facts(job)
    raw_kind = job.get("kind")
    label = kind_label(raw_kind)
    name = clean_text(job.get("name"), NAME_MAX)
    fallback = f"Untitled {label if label in ('CPU', 'GPU') else label.lower()} job"
    stale, _ = report_staleness(f.state, f.last_report_at, now, report_interval_s)
    pill = status_pill(f.state, f.local_state, stale=stale)
    created = parse_time(job.get("created_at"))
    candidates = [f.finished_at, f.last_report_at, f.started_at, created]
    updated = max((t for t in candidates if t is not None), default=None)
    return JobRow(
        id=clean_text(job.get("id"), 64),
        name=name or fallback,
        named=bool(name),
        kind=clean_text(raw_kind, 24),
        kind_label=label,
        pill=pill.key,
        pill_label=pill.label,
        pill_icon=pill.icon,
        progress=100 if f.state == SUCCEEDED else f.progress,
        created=format_relative(created, now),
        updated=format_relative(updated, now),
        created_time=format_time(created),
        updated_time=format_time(updated),
        href=job_href(job.get("id")),
        terminal=f.state in TERMINAL_STATES,
    )


def job_rows(jobs: object, *, now: datetime, report_interval_s: int = 15) -> list[JobRow]:
    if not isinstance(jobs, list):
        return []
    return [
        job_row(job, now=now, report_interval_s=report_interval_s)
        for job in jobs
        if isinstance(job, dict)
    ]


@dataclass(frozen=True)
class LogRow:
    id: int
    attempt: int
    source: str  # "controller" | "agent" | "other"
    source_label: str  # "UDCS" | "Lab machine" | "Other"
    message: str  # cleaned, clipped; shown verbatim (escaped) in the log viewer
    time: TimeText | None


def _message(source: str, value: object) -> str:
    text = clean_text(value, LOG_MESSAGE_MAX)
    # Agent text can carry node-local paths; controller lines are UDCS's own wording.
    return redact_paths(text) if source == "agent" else text


def log_rows(logs: object) -> list[LogRow]:
    """Every line, recognised or not, in the order given (by id)."""
    if not isinstance(logs, list):
        return []
    rows = []
    for entry in logs:
        if not isinstance(entry, dict):
            continue
        source = entry.get("source")
        source = source if source in _SOURCE_LABELS else "other"
        rows.append(
            LogRow(
                id=as_int(entry.get("id")),
                attempt=max(0, as_int(entry.get("attempt"))),
                source=source,
                source_label=_SOURCE_LABELS.get(source, "Other"),
                message=_message(source, entry.get("message")),
                time=format_time(entry.get("at")),
            )
        )
    return rows
