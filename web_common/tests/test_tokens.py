"""Design-token checks: every declared text/background pair meets WCAG 2.x contrast."""

import re
from pathlib import Path

import pytest

TOKENS = Path(__file__).resolve().parents[1] / "src" / "udcs_web_common" / "static" / "tokens.css"


def _tokens() -> dict[str, str]:
    text = TOKENS.read_text(encoding="utf-8")
    return {
        name: value.upper()
        for name, value in re.findall(r"--([a-z0-9-]+)\s*:\s*(#[0-9a-fA-F]{6})\s*;", text)
    }


def _luminance(hex_colour: str) -> float:
    channels = [int(hex_colour[i : i + 2], 16) / 255 for i in (1, 3, 5)]
    lin = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in channels]
    return 0.2126 * lin[0] + 0.7152 * lin[1] + 0.0722 * lin[2]


def _ratio(a: str, b: str) -> float:
    hi, lo = sorted((_luminance(a), _luminance(b)), reverse=True)
    return (hi + 0.05) / (lo + 0.05)


def _pairs() -> list[tuple[str, str, float]]:
    pairs: list[tuple[str, str, float]] = []
    for fg in ("text-1", "text-2", "text-3", "action-text"):
        for bg in ("canvas", "surface-1", "surface-2"):
            pairs.append((fg, bg, 4.5))
    pairs.append(("#FFFFFF", "action-fill", 4.5))
    for bg in ("surface-1", "surface-2"):
        pairs.append(("border-strong", bg, 3.0))
    for fg in ("work", "ok", "held", "protected", "danger"):
        pairs.append((fg, "canvas", 3.0))
    return pairs


def test_declared_text_pairs_meet_wcag_aa():
    tokens = _tokens()
    failures = []
    for fg, bg, minimum in _pairs():
        fg_hex = fg if fg.startswith("#") else tokens[fg]
        bg_hex = bg if bg.startswith("#") else tokens[bg]
        ratio = _ratio(fg_hex, bg_hex)
        if ratio < minimum:
            failures.append(f"{fg} {fg_hex} on {bg} {bg_hex}: {ratio:.2f} < {minimum}")
    assert not failures, "\n".join(failures)


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("canvas", "#0A1020"),
        ("rail", "#070B15"),
        ("surface-1", "#0F1A2E"),
        ("surface-2", "#14213A"),
        ("action-fill", "#2563EB"),
        ("action-text", "#5B9BF8"),
        ("border-strong", "#5B6F95"),
        ("work", "#22D3EE"),
    ],
)
def test_spec_tokens_are_declared(name, value):
    assert _tokens()[name] == value
