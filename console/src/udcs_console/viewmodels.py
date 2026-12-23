"""Presentation helpers for the console: pill, fleet-map tile and usage-split-bar geometry.

Pure functions, no I/O and no template or route imports, so they are unit-tested on their
own. Everything a template needs to draw something whose size or colour depends on data is
decided here and reaches the page as a class name or an SVG attribute: the CSP forbids
`style=`, so there is no other way to set a width.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import NamedTuple

# A heartbeat older than this is drawn hatched on the fleet map. The agent beats every 15 s
# by default, so 30 s is two missed beats: the node still counts as online but is late.
STALE_HEARTBEAT_SECONDS = 30


class Pill(NamedTuple):
    css: str  # one of the pill--* classes in base.css
    icon: str  # a sprite id in icons.svg
    label: str


# One table for every state the console shows: node status and admin state, job and job-group
# state. The label is always text; colour never carries the meaning alone. Cyan (work) is
# reserved for work that is actually running.
_PILLS: dict[str, Pill] = {
    # nodes: connection status / admin state
    "online": Pill("ok", "circle-check", "online"),
    "offline": Pill("neutral", "plug-connected-x", "offline"),
    "maintenance": Pill("admin", "settings", "maintenance"),
    "pending": Pill("held", "hourglass", "pending"),
    "revoked": Pill("danger", "shield-x", "revoked"),
    "active": Pill("ok", "circle-check", "active"),
    "approved": Pill("ok", "circle-check", "approved"),
    # jobs and job groups
    "queued": Pill("neutral", "clock", "queued"),
    "assigned": Pill("neutral", "hourglass", "assigned"),
    "running": Pill("work", "player-play", "running"),
    "succeeded": Pill("ok", "circle-check", "succeeded"),
    "failed": Pill("danger", "circle-x", "failed"),
    "cancelled": Pill("neutral", "x", "cancelled"),
}
_UNKNOWN = Pill("neutral", "info-circle", "unknown")


def pill_for(state: object) -> Pill:
    """The pill for a node, job or group state. An unrecognised state is shown as itself in
    a neutral pill rather than being hidden or mislabelled."""
    key = str(state).strip().lower() if state is not None else ""
    known = _PILLS.get(key)
    if known is not None:
        return known
    return Pill("neutral", "info-circle", key) if key else _UNKNOWN


# Protection level (from the node's last report) as a pill. The levels run from most to least
# generous; the colours follow how much the node is lending, not whether anything is wrong.
_LEVEL_PILLS: dict[str, Pill] = {
    "open": Pill("ok", "circle-check", "open"),
    "away": Pill("ok", "clock", "away"),
    "shared": Pill("held", "user", "shared"),
    "constrained": Pill("protected", "alert-triangle", "constrained"),
    "protected": Pill("protected", "shield-x", "protected"),
    "maintenance": Pill("admin", "settings", "maintenance"),
}


def level_pill(level: object) -> Pill:
    key = str(level).strip().lower() if level is not None else ""
    return _LEVEL_PILLS.get(key) or (Pill("neutral", "info-circle", key) if key else _UNKNOWN)


# -- width classes ------------------------------------------------------------------------


def width_class(percent: object) -> str:
    """`w-N` (N a multiple of 5, 0..100) for a percentage: the CSP-safe stand-in for a
    style width. Missing, non-numeric or non-finite values give `w-0`."""
    try:
        value = float(percent)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return "w-0"
    if not math.isfinite(value):
        return "w-0"
    return f"w-{round(min(100.0, max(0.0, value)) / 5) * 5}"


# -- usage split bar ----------------------------------------------------------------------

BAR_WIDTH = 100  # the SVG viewBox is 0 0 100 N, so a width is a percentage of capacity


@dataclass(frozen=True)
class SplitBar:
    """UDCS, other and free as three adjacent rects. When reported, the three widths sum to
    exactly BAR_WIDTH. `reported` is False when the node sent no usage: the page then says
    "Not reported" instead of drawing an empty bar that would read as "idle"."""

    reported: bool
    udcs_width: float = 0.0
    other_x: float = 0.0
    other_width: float = 0.0
    free_x: float = 0.0
    free_width: float = 0.0
    udcs_percent: float = 0.0
    other_percent: float = 0.0
    free_percent: float = 0.0


NOT_REPORTED = SplitBar(reported=False)


def _number(value: object) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        number = float(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None
    return number if math.isfinite(number) else None


def split_bar(udcs: object, total: object, capacity: object) -> SplitBar:
    """Geometry for one resource. `total` is everything in use (UDCS plus other, the
    contract's UsageSplit.total); `capacity` is what 100% of the bar means (100 for a
    percentage, the installed bytes for memory). Values are clamped so a slightly
    inconsistent report cannot draw outside the bar: udcs to 0..capacity, total to
    udcs..capacity. A missing value or a non-positive capacity is "not reported"."""
    used_by_udcs, in_use, cap = _number(udcs), _number(total), _number(capacity)
    if used_by_udcs is None or in_use is None or cap is None or cap <= 0:
        return NOT_REPORTED
    udcs_share = min(max(used_by_udcs, 0.0), cap)
    total_share = min(max(in_use, udcs_share), cap)
    u = round(udcs_share / cap * BAR_WIDTH, 2)
    o = round((total_share - udcs_share) / cap * BAR_WIDTH, 2)
    o = min(o, round(BAR_WIDTH - u, 2))
    f = round(BAR_WIDTH - u - o, 2)  # the remainder, so the three always sum to BAR_WIDTH
    return SplitBar(
        reported=True,
        udcs_width=u,
        other_x=u,
        other_width=o,
        free_x=round(u + o, 2),
        free_width=f,
        udcs_percent=round(u, 1),
        other_percent=round(o, 1),
        free_percent=round(f, 1),
    )


# -- fleet map ----------------------------------------------------------------------------

# Protection levels from the node's last report (ProtectionLevel); shown on online nodes.
LEVELS = ("open", "away", "shared", "constrained", "protected", "maintenance")


@dataclass(frozen=True)
class Tile:
    css: str  # the full class attribute value
    label: str  # accessible state text: "online, shared", "offline, heartbeat 2 min ago", ...
    stale: bool


def tile_size(gpu_count: int, logical_cores: int | None) -> str:
    """Server-chosen size class: more capable machines get a bigger tile."""
    if gpu_count > 0:
        return "lg"
    if logical_cores is not None and logical_cores >= 8:
        return "md"
    return "sm"


def tile_for(
    status: str,
    *,
    level: str | None = None,
    heartbeat_age_seconds: float | None = None,
    size: str = "sm",
) -> Tile:
    """Class and accessible text for one node tile.

    `status` is online, offline, maintenance, pending or revoked. Colour follows the state
    (online by protection level, offline outlined and dim, maintenance violet, pending
    dashed, revoked muted); an online or maintenance node whose last heartbeat is older than
    STALE_HEARTBEAT_SECONDS (or that never sent one) is hatched as well.
    """
    state = (
        status
        if status in ("online", "offline", "maintenance", "pending", "revoked")
        else "offline"
    )
    classes = ["tile", f"tile--{size if size in ('sm', 'md', 'lg') else 'sm'}", f"tile--{state}"]
    text = state
    if state == "online" and level in LEVELS:
        classes.append(f"tile--lvl-{level}")
        text = f"online, {level}"
    stale = state in ("online", "maintenance") and (
        heartbeat_age_seconds is None or heartbeat_age_seconds > STALE_HEARTBEAT_SECONDS
    )
    if stale:
        classes.append("tile--stale")
        text += ", heartbeat late" if heartbeat_age_seconds is not None else ", no heartbeat"
    return Tile(" ".join(classes), text, stale)
