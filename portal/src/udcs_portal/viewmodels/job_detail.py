"""Job detail: the facts panel, the result panel and log lines with attempt dividers.

Plain data only; templates escape. Node identity is never read (H10).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from udcs_portal.viewmodels.jobs import LogRow
from udcs_portal.viewmodels.journey import (
    ASSIGNED,
    CHECKSUM_BODY,
    CHECKSUM_WHY,
    QUEUED,
    job_facts,
)
from udcs_web_common.viewmodels.format import (
    NOT_REPORTED,
    TimeText,
    as_float,
    as_int,
    clean_text,
    format_bytes,
    format_count,
    format_duration,
    format_relative,
    format_time,
)

NO_RESULT = "No result is available for this job."
CHECKSUM_MISMATCH = "The result did not match the expected checksum."


@dataclass(frozen=True)
class Fact:
    label: str
    value: str
    time: TimeText | None = None  # when set, `value` is relative and the time is the title


def fact_rows(job: dict, *, now: datetime) -> list[Fact]:
    f = job_facts(job)
    started = f.state not in (QUEUED, ASSIGNED) or f.started_at is not None
    cpu = as_float(job.get("cpu_seconds"))
    memory = as_int(job.get("memory_bytes"))

    def when(value: datetime | None, empty: str) -> Fact:
        text = format_time(value)
        return Fact("", format_relative(value, now) if text else empty, text)

    def labelled(label: str, fact: Fact) -> Fact:
        return Fact(label, fact.value, fact.time)

    return [
        Fact("Attempt", str(f.attempt) if f.attempt else "Not started yet"),
        Fact("Requeues", format_count(f.requeues)),
        Fact("Failures", format_count(f.failures)),
        Fact("CPU time", format_duration(cpu) if started and cpu > 0 else NOT_REPORTED),
        Fact("Memory", format_bytes(memory) if started and memory > 0 else NOT_REPORTED),
        labelled("Last report", when(f.last_report_at, NOT_REPORTED)),
        labelled("Started", when(f.started_at, "Not started yet")),
        labelled("Finished", when(f.finished_at, "Not finished")),
    ]


@dataclass(frozen=True)
class ResultPanel:
    headline: str
    why: str | None
    verified: bool
    units: str | None
    checksum: str | None


def result_panel(payload: object) -> ResultPanel | None:
    """The result panel for `GET /jobs/{id}/result`, or None when it is not usable."""
    if not isinstance(payload, dict) or not isinstance(payload.get("result"), dict):
        return None
    result = payload["result"]
    units = format_count(result.get("units")) if "units" in result else None
    checksum = clean_text(result.get("checksum"), 40) or None
    if payload.get("verified") is True:
        return ResultPanel(CHECKSUM_BODY, CHECKSUM_WHY, True, units, checksum)
    return ResultPanel(CHECKSUM_MISMATCH, None, False, units, checksum)


@dataclass(frozen=True)
class LogLine:
    row: LogRow
    divider: int | None  # the attempt number when a new attempt starts here


def log_lines(rows: list[LogRow], previous_attempt: int = 1) -> list[LogLine]:
    """Rows with an attempt divider wherever the attempt changes (never before attempt 1)."""
    lines = []
    current = previous_attempt
    for row in rows:
        divider = row.attempt if row.attempt > 0 and row.attempt != current else None
        if row.attempt > 0:
            current = row.attempt
        lines.append(LogLine(row, divider))
    return lines
