"""Formatting helpers: total functions, plain text, no timing promises."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone

import pytest

from udcs_web_common.viewmodels.format import (
    as_float,
    as_int,
    clean_text,
    format_bytes,
    format_count,
    format_duration,
    format_relative,
    format_time,
    parse_time,
    redact_paths,
)

NOW = datetime(2026, 12, 3, 12, 0, tzinfo=UTC)


@pytest.mark.parametrize(
    ("value", "text"),
    [
        (0, "0 B"),
        (1023, "1023 B"),
        (1024, "1.0 KiB"),
        (1536, "1.5 KiB"),
        (1024**2 - 1, "1.0 MiB"),
        (16 * 1024**3, "16.0 GiB"),
        (-5, "0 B"),
        (None, "Not reported"),
        (True, "Not reported"),
        (float("nan"), "Not reported"),
    ],
)
def test_format_bytes(value, text):
    assert format_bytes(value) == text


@pytest.mark.parametrize(
    ("seconds", "text"),
    [
        (0, "0 s"),
        (59.9, "59 s"),
        (60, "1 min"),
        (200, "3 min 20 s"),
        (3600, "1 h"),
        (7500, "2 h 05 min"),
        (86400 * 3 + 3600 * 4, "3 d 4 h"),
        (-4, "0 s"),
        (None, "Not reported"),
        (float("inf"), "Not reported"),
    ],
)
def test_format_duration(seconds, text):
    assert format_duration(seconds) == text


@pytest.mark.parametrize(
    ("age", "text"),
    [
        (-30, "just now"),  # clock skew: never "in 30 s"
        (5, "just now"),
        (40, "40 s ago"),
        (300, "5 min ago"),
        (7200, "2 h ago"),
        (86400 * 2, "2 d ago"),
        (86400 * 30, "3 Nov 2026"),
    ],
)
def test_format_relative(age, text):
    assert format_relative(NOW - timedelta(seconds=age), NOW) == text
    assert format_relative((NOW - timedelta(seconds=age)).isoformat(), NOW) == text


def test_format_relative_bad_input():
    assert format_relative("garbage", NOW) == "Not reported"
    assert format_relative(None, NOW) == "Not reported"


def test_parse_time():
    assert parse_time("2026-12-03T12:00:00Z") == NOW
    assert parse_time("2026-12-03T12:00:00") == NOW  # naive -> UTC
    assert parse_time("2026-12-03T13:00:00+01:00") == NOW
    for bad in ("", "yesterday", 5, None, []):
        assert parse_time(bad) is None


def test_format_time_local_and_utc():
    cet = timezone(timedelta(hours=1), "CET")
    text = format_time("2026-12-03T12:05:00+00:00", local_tz=cet)
    assert text is not None
    assert text.iso == "2026-12-03T12:05:00Z"
    assert text.local == "3 Dec 2026, 13:05 CET"
    assert text.utc == "3 Dec 2026, 12:05 UTC"
    assert text.clock == "13:05:00"  # short local time for the job log, no zone name
    assert format_time("nope") is None


def test_clean_text():
    assert clean_text("a\tb\n\nc") == "a b c"
    assert clean_text("x" + chr(0x202E) + "y" + chr(0x2066) + "z\x00\x1b") == "xyz"
    assert clean_text("abcdef", 4) == "abc" + chr(0x2026)
    assert clean_text(None) == "" and clean_text(42) == "42"
    assert clean_text("<script>") == "<script>"  # escaping is the template's job


def test_numbers():
    assert format_count(1234567) == "1,234,567" and format_count(2.6) == "3"
    assert format_count("5") == "Not reported"
    assert as_int("12") == 12 and as_int(True) == 0 and as_int(float("nan"), 3) == 3
    assert as_float(2) == 2.0 and as_float("x", 1.5) == 1.5


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (
            "start_failed: [WinError 5] Denied: 'C:\\ProgramData\\UDCS\\agent\\work\\abc'",
            "start_failed: [WinError 5] Denied: '<path>'",
        ),
        ("\\\\labsrv\\share\\x.py", "<path>"),
        ("/home/sam/proj/main.py line 3", "<path> line 3"),
        ("open D:\\data\\in.csv failed", "open <path> failed"),
        ("http://example.com/a/b", "http://example.com/a/b"),
        ("1/2 done", "1/2 done"),
        ("kind cpu/gpu", "kind cpu/gpu"),
        ("single /tmp only", "single /tmp only"),
    ],
)
def test_redact_paths(text, expected):
    assert redact_paths(text) == expected
