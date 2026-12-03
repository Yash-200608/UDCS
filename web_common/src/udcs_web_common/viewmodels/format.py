"""Formatting for view-models: bytes, durations, counts, relative and absolute times.

Every function is total: malformed input (None, a wrong type, NaN, an unparseable
timestamp) gives a defined result rather than an exception, because view-models turn
controller JSON into page data and a page must never 500 on one odd field.

All results are plain text. Templates escape them; nothing here produces HTML.
"""

from __future__ import annotations

import math
import re
import unicodedata
from dataclasses import dataclass
from datetime import UTC, datetime, tzinfo

NOT_REPORTED = "Not reported"

_BYTE_UNITS = ("B", "KiB", "MiB", "GiB", "TiB", "PiB")
# Bidi embeddings, overrides and isolates, plus the implicit marks: they can reorder
# the surrounding page text ("Trojan Source" style), so they are removed from any
# controller-supplied string before it is shown.
_BIDI = frozenset("\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069\u061c")
_SPACES = re.compile(r"\s+")


def as_int(value: object, default: int = 0) -> int:
    """An int from controller JSON; bools, NaN, infinities and junk give `default`."""
    if isinstance(value, bool):
        return default
    if isinstance(value, int):
        return value
    if isinstance(value, float) and math.isfinite(value):
        return int(value)
    if isinstance(value, str):
        try:
            return int(value.strip())
        except ValueError:
            return default
    return default


def as_float(value: object, default: float = 0.0) -> float:
    if isinstance(value, bool):
        return default
    if isinstance(value, int | float):
        result = float(value)
        return result if math.isfinite(result) else default
    return default


def clean_text(value: object, max_len: int = 200) -> str:
    """Printable, single-line text clipped to `max_len` characters (with an ellipsis).

    Control characters (C0, C1, DEL), bidi controls and other format characters are
    removed and runs of whitespace collapse to one space, so a hostile job name or log
    line can neither break the layout nor reorder the text around it.
    """
    if value is None:
        return ""
    text = str(value)
    kept = []
    for ch in text:
        if ch in _BIDI:
            continue
        category = unicodedata.category(ch)
        if category in ("Cc", "Cf", "Cs", "Co", "Cn"):
            kept.append(" " if ch in "\t\n\r\x0b\x0c" else "")
            continue
        kept.append(ch)
    text = _SPACES.sub(" ", "".join(kept)).strip()
    if max_len > 0 and len(text) > max_len:
        text = text[: max(0, max_len - 1)].rstrip() + "\u2026"
    return text


def format_count(value: object) -> str:
    """12345 -> '12,345'. Non-numbers give 'Not reported'."""
    if isinstance(value, bool) or not isinstance(value, int | float):
        return NOT_REPORTED
    if isinstance(value, float):
        if not math.isfinite(value):
            return NOT_REPORTED
        value = round(value)
    return f"{int(value):,}"


def format_bytes(value: object) -> str:
    """Binary units with one decimal above bytes: 1536 -> '1.5 KiB'. Negative -> '0 B'."""
    if isinstance(value, bool) or not isinstance(value, int | float):
        return NOT_REPORTED
    if isinstance(value, float) and not math.isfinite(value):
        return NOT_REPORTED
    size = max(0.0, float(value))
    unit = 0
    while size >= 1024 and unit < len(_BYTE_UNITS) - 1:
        size /= 1024
        unit += 1
    if unit == 0:
        return f"{int(size)} B"
    shown = f"{size:.1f}"
    if shown == "1024.0" and unit < len(_BYTE_UNITS) - 1:  # 1023.96 KiB rounds up
        shown, unit = "1.0", unit + 1
    return f"{shown} {_BYTE_UNITS[unit]}"


def format_duration(seconds: object) -> str:
    """A whole-second duration: '45 s', '3 min 20 s', '2 h 05 min', '3 d 4 h'."""
    if isinstance(seconds, bool) or not isinstance(seconds, int | float):
        return NOT_REPORTED
    if isinstance(seconds, float) and not math.isfinite(seconds):
        return NOT_REPORTED
    total = max(0, int(seconds))
    if total < 60:
        return f"{total} s"
    minutes, secs = divmod(total, 60)
    if minutes < 60:
        return f"{minutes} min" if secs == 0 else f"{minutes} min {secs} s"
    hours, minutes = divmod(minutes, 60)
    if hours < 24:
        return f"{hours} h" if minutes == 0 else f"{hours} h {minutes:02d} min"
    days, hours = divmod(hours, 24)
    return f"{days} d" if hours == 0 else f"{days} d {hours} h"


def parse_time(value: object) -> datetime | None:
    """An aware datetime from an ISO 8601 string or datetime; naive values are UTC."""
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str) and value:
        text = value.strip()
        if text.endswith(("Z", "z")):
            text = text[:-1] + "+00:00"
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError:
            return None
    else:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed


def format_relative(then: object, now: datetime) -> str:
    """'just now', '40 s ago', '5 min ago', '3 h ago', '2 d ago', then a date.

    A time in the future (clock skew between machines) reads 'just now', never
    'in 5 s': the portal makes no timing promises.
    """
    moment = parse_time(then)
    if moment is None:
        return NOT_REPORTED
    age = (now - moment).total_seconds()
    if age < 10:
        return "just now"
    if age < 60:
        return f"{int(age)} s ago"
    if age < 3600:
        return f"{int(age // 60)} min ago"
    if age < 86400:
        return f"{int(age // 3600)} h ago"
    if age < 7 * 86400:
        return f"{int(age // 86400)} d ago"
    return format_date(moment)


def format_date(moment: datetime) -> str:
    return f"{moment.day} {moment:%b %Y}"


@dataclass(frozen=True)
class TimeText:
    """One instant for a `<time>` element: `iso` for the datetime attribute, `local` as
    the visible text and `utc` for the title, so either reading is one hover away."""

    iso: str
    local: str
    utc: str
    clock: str = ""  # local HH:MM:SS, for dense lists such as the job log


def format_time(value: object, *, local_tz: tzinfo | None = None) -> TimeText | None:
    """Local (the portal host's zone unless `local_tz` is given) and UTC renderings."""
    moment = parse_time(value)
    if moment is None:
        return None
    utc = moment.astimezone(UTC)
    local = moment.astimezone(local_tz) if local_tz is not None else moment.astimezone()
    zone = local.tzname() or local.strftime("%z")
    return TimeText(
        iso=utc.isoformat().replace("+00:00", "Z"),
        local=f"{format_date(local)}, {local:%H:%M} {zone}".rstrip(),
        utc=f"{format_date(utc)}, {utc:%H:%M} UTC",
        clock=f"{local:%H:%M:%S}",
    )


# Node-local file paths in agent-supplied text: a Windows drive path, a UNC path, or a
# POSIX absolute path of two or more segments. A "/" after a word character or ":" is not
# a path start, so URLs (http://x/y) and ratios (1/2, cpu/gpu) survive.
_PATH = re.compile(
    r"[A-Za-z]:\\[^\s'\"]+"
    r"|\\\\[^\s'\"\\]+\\[^\s'\"]+"
    r"|(?<![\w:/])/[^\s'\"/]+(?:/[^\s'\"/]+)+"
)


def redact_paths(text: str) -> str:
    """`text` with file paths replaced by "<path>" (templates escape the result)."""
    return _PATH.sub("<path>", text)
