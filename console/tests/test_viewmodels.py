"""Presentation helpers: pills, fleet-map tiles and usage split bars (pure functions)."""

from __future__ import annotations

import math

import pytest

from udcs_console.viewmodels import (
    BAR_WIDTH,
    STALE_HEARTBEAT_SECONDS,
    level_pill,
    pill_for,
    split_bar,
    tile_for,
    tile_size,
    width_class,
)

NODE_STATES = ("online", "offline", "maintenance", "pending", "revoked", "active")
JOB_STATES = ("queued", "assigned", "running", "succeeded", "failed", "cancelled")
LEVELS = ("open", "away", "shared", "constrained", "protected", "maintenance")


@pytest.mark.parametrize("state", NODE_STATES + JOB_STATES + ("approved",))
def test_every_node_and_job_state_has_a_pill_with_a_text_label(state):
    p = pill_for(state)
    assert p.label == state  # text, never colour alone
    assert p.icon and p.css in {"ok", "held", "protected", "danger", "admin", "work", "neutral"}


def test_pill_colours_follow_the_state():
    assert pill_for("online").css == "ok"
    assert pill_for("offline").css == "neutral"
    assert pill_for("maintenance").css == "admin"
    assert pill_for("pending").css == "held"
    assert pill_for("revoked").css == "danger"
    assert pill_for("failed").css == "danger"


def test_only_running_work_is_cyan():
    cyan = [s for s in NODE_STATES + JOB_STATES if pill_for(s).css == "work"]
    assert cyan == ["running"]


def test_unknown_state_is_shown_as_itself_in_a_neutral_pill():
    p = pill_for("Weird")
    assert (p.css, p.label) == ("neutral", "weird")
    assert pill_for(None).css == "neutral" and pill_for("").label == "unknown"


@pytest.mark.parametrize("level", LEVELS)
def test_every_protection_level_has_a_pill(level):
    assert level_pill(level).label == level
    assert level_pill("nonsense").css == "neutral"


@pytest.mark.parametrize(
    ("percent", "expected"),
    [
        (0, "w-0"),
        (2, "w-0"),
        (3, "w-5"),
        (47.4, "w-45"),
        (100, "w-100"),
        (250, "w-100"),
        (-5, "w-0"),
        (None, "w-0"),
        ("x", "w-0"),
        (math.nan, "w-0"),
        (math.inf, "w-0"),
    ],
)
def test_width_class_is_a_five_percent_step_clamped_to_0_100(percent, expected):
    assert width_class(percent) == expected


def _widths(bar):
    return bar.udcs_width, bar.other_width, bar.free_width


def test_split_bar_widths_sum_to_the_bar_and_are_adjacent():
    bar = split_bar(10, 40, 100)
    assert bar.reported
    assert _widths(bar) == (10.0, 30.0, 60.0)
    assert sum(_widths(bar)) == pytest.approx(BAR_WIDTH)
    assert bar.other_x == bar.udcs_width and bar.free_x == bar.udcs_width + bar.other_width


@pytest.mark.parametrize(
    ("udcs", "total", "capacity"),
    [
        (1, 3, 7),
        (1 / 3, 2 / 3, 1),
        (2**30, 8 * 2**30, 16 * 2**30),
        (0, 0, 100),
        (100, 100, 100),
        (55.55, 77.77, 100),
    ],
)
def test_split_bar_always_sums_to_exactly_the_bar_width(udcs, total, capacity):
    bar = split_bar(udcs, total, capacity)
    assert sum(_widths(bar)) == pytest.approx(BAR_WIDTH, abs=1e-9)
    assert all(w >= 0 for w in _widths(bar))


def test_split_bar_with_a_missing_value_is_not_reported():
    assert not split_bar(None, None, 100).reported
    assert not split_bar(5, None, 100).reported
    assert not split_bar(None, 5, 100).reported
    assert not split_bar(5, 10, None).reported
    assert _widths(split_bar(None, None, 100)) == (0.0, 0.0, 0.0)  # nothing to draw


@pytest.mark.parametrize("capacity", [0, -1, math.nan, "x"])
def test_split_bar_needs_a_positive_capacity(capacity):
    assert not split_bar(1, 2, capacity).reported


def test_split_bar_clamps_inconsistent_values():
    over = split_bar(150, 300, 100)  # beyond capacity
    assert _widths(over) == (100.0, 0.0, 0.0)
    below = split_bar(30, 10, 100)  # total smaller than the UDCS part
    assert _widths(below) == (30.0, 0.0, 70.0)
    negative = split_bar(-5, 20, 100)
    assert _widths(negative) == (0.0, 20.0, 80.0)
    assert not split_bar(math.nan, 5, 100).reported
    assert not split_bar(True, 5, 100).reported  # a bool is not a measurement


def test_split_bar_percentages_for_the_text_alternative():
    bar = split_bar(1, 3, 8)
    assert (bar.udcs_percent, bar.other_percent) == (12.5, 25.0)
    assert bar.free_percent == 62.5


@pytest.mark.parametrize("level", ["open", "away", "shared", "constrained", "protected"])
def test_online_tile_is_coloured_by_protection_level(level):
    t = tile_for("online", level=level, heartbeat_age_seconds=3)
    assert f"tile--lvl-{level}" in t.css.split() and "tile--online" in t.css.split()
    assert not t.stale and t.label == f"online, {level}"


def test_online_tile_without_a_level_has_no_level_class():
    t = tile_for("online", level=None, heartbeat_age_seconds=3)
    assert "tile--lvl-" not in t.css and t.label == "online"
    assert "tile--lvl-" not in tile_for("online", level="bogus", heartbeat_age_seconds=1).css


@pytest.mark.parametrize("state", ["offline", "maintenance", "pending", "revoked"])
def test_every_other_state_has_its_own_tile_class(state):
    t = tile_for(state, level="shared", heartbeat_age_seconds=1)
    assert f"tile--{state}" in t.css.split()
    assert "tile--lvl-shared" not in t.css  # the level only colours an online node
    assert t.label.startswith(state)


def test_heartbeat_older_than_30_seconds_is_hatched():
    fresh = tile_for("online", heartbeat_age_seconds=STALE_HEARTBEAT_SECONDS)
    late = tile_for("online", heartbeat_age_seconds=STALE_HEARTBEAT_SECONDS + 1)
    assert not fresh.stale and "tile--stale" not in fresh.css
    assert late.stale and "tile--stale" in late.css.split() and "heartbeat late" in late.label
    never = tile_for("online", heartbeat_age_seconds=None)
    assert never.stale and "no heartbeat" in never.label
    assert tile_for("maintenance", heartbeat_age_seconds=90).stale


def test_pending_revoked_and_offline_tiles_are_not_hatched():
    for state in ("pending", "revoked", "offline"):
        assert not tile_for(state, heartbeat_age_seconds=None).stale


def test_unknown_state_falls_back_to_offline_styling():
    assert "tile--offline" in tile_for("weird").css.split()


def test_tile_size_classes_are_chosen_from_the_hardware():
    assert tile_size(1, 4) == "lg"
    assert tile_size(0, 16) == "md"
    assert tile_size(0, 4) == "sm" and tile_size(0, None) == "sm"
    assert "tile--lg" in tile_for("online", size="lg").css.split()
    assert "tile--sm" in tile_for("online", size="bogus").css.split()


def test_fleet_map_leaves_out_revoked_nodes():
    from datetime import UTC, datetime

    from udcs_console.routes.nodes import fleet_groups

    def node(i, state, lab="Lab"):
        return {
            "id": i,
            "name": f"N{i}",
            "lab": lab,
            "admin_state": state,
            "connectivity": "online",
            "inventory": {},
            "latest_telemetry": None,
            "last_heartbeat_at": None,
        }

    groups = fleet_groups(
        [node(1, "active"), node(2, "revoked"), node(3, "revoked", lab="Gone")],
        datetime.now(UTC),
    )
    assert [g["lab"] for g in groups] == ["Lab"]
    assert [t["name"] for t in groups[0]["tiles"]] == ["N1"]
