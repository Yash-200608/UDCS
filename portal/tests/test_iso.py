"""Pool hero geometry: counts not machines, integer points inside the viewBox."""

from __future__ import annotations

import math
import re

import pytest

from udcs_portal.svg.iso import (
    CAPTION,
    EMPTY_CAPTION,
    MAX_CUBES,
    VIEW_BOX,
    VIEW_H,
    VIEW_W,
    Scene,
    pool_scene,
)

POINT = re.compile(r"(-?\d+),(-?\d+)")


def points(text: str) -> list[tuple[int, int]]:
    parts = text.split(" ")
    found = [POINT.fullmatch(p) for p in parts]
    assert all(found), f"not integer points: {text!r}"
    return [(int(m.group(1)), int(m.group(2))) for m in found if m]


def all_points(scene: Scene) -> list[tuple[int, int]]:
    shapes = [*scene.cubes, scene.platform]
    pts = [p for c in shapes for face in (c.top, c.left, c.right) for p in points(face)]
    if scene.link:
        pts += points(scene.link.points)
    return pts


def expected_blocks(online: int, maintenance: int, offline: int) -> tuple[int, int]:
    total = online + maintenance + offline
    bucket = max(1, math.ceil(total / MAX_CUBES))
    return sum(math.ceil(n / bucket) for n in (online, maintenance, offline)), bucket


@pytest.mark.parametrize("n", [0, 1, 2, 63, 64, 65, 500])
@pytest.mark.parametrize("own_running", [0, 1])
def test_scene_at_size(n, own_running):
    scene = pool_scene(n, 0, 0, own_running)
    count, bucket = expected_blocks(n, 0, 0)
    assert len(scene.cubes) == count
    assert scene.bucket == bucket
    assert scene.bucket == (1 if n <= 64 else math.ceil(n / 64))
    assert scene.view_box == VIEW_BOX == "0 0 640 360"
    for x, y in all_points(scene):
        assert 0 <= x <= VIEW_W and 0 <= y <= VIEW_H
    assert all(c.cls == "cube cube--online" for c in scene.cubes)
    assert scene.platform.cls == "platform"
    if n == 0:
        assert scene.caption == EMPTY_CAPTION
        assert scene.desc.startswith("No lab computers have joined the pool yet.")
    else:
        assert scene.caption == CAPTION
        assert scene.desc.startswith(f"{n} lab computer{'s' if n != 1 else ''} online")
    if bucket > 1:
        assert scene.block_note == f"1 block = up to {bucket} machines"
        assert f"Each block stands for up to {bucket} computers." in scene.desc
    else:
        assert scene.block_note is None
    assert (scene.link is not None) is bool(own_running)


@pytest.mark.parametrize(
    "counts", [(3, 1, 2), (0, 0, 7), (40, 20, 4), (63, 1, 64), (480, 3, 17), (1, 1, 1)]
)
def test_status_classes_and_text_alternative_match_counts(counts):
    online, maintenance, offline = counts
    scene = pool_scene(online, maintenance, offline, 0)
    count, bucket = expected_blocks(*counts)
    assert len(scene.cubes) == count <= MAX_CUBES + 2
    by_class = {s: sum(c.cls == f"cube cube--{s}" for c in scene.cubes) for s in counts_keys()}
    assert by_class == {
        "online": math.ceil(online / bucket),
        "maintenance": math.ceil(maintenance / bucket),
        "offline": math.ceil(offline / bucket),
    }
    plural = "" if online == 1 else "s"
    assert scene.desc.startswith(
        f"{online} lab computer{plural} online, {maintenance} in maintenance and {offline} offline."
    )


def counts_keys() -> tuple[str, ...]:
    return ("online", "maintenance", "offline")


def test_link_ends_at_the_platform_never_a_cube():
    scene = pool_scene(5, 1, 0, 2)
    assert scene.link is not None
    start, end = points(scene.link.points)
    left_corner = points(scene.platform.top)[3]
    assert end == left_corner
    cube_points = {p for c in scene.cubes for f in (c.top, c.left, c.right) for p in points(f)}
    assert end not in cube_points
    assert start[0] > scene.you.x
    assert "2 of your jobs are running" in scene.desc
    assert "live" in scene.link.cls


def test_cube_edges_and_platform():
    for n in (1, 2, 9, 64):
        scene = pool_scene(n, 0, 0, 0)
        top = points(scene.cubes[0].top)
        edge = math.dist(top[0], top[1])
        left = points(scene.cubes[0].left)
        height = left[3][1] - left[0][1]
        assert 0 < edge <= 48 and 0 < height <= 48
        plat = points(scene.platform.top)
        px = [p[0] for p in plat]
        for cube in scene.cubes:
            xs = [p[0] for f in (cube.top, cube.left, cube.right) for p in points(f)]
            assert min(px) < min(xs) and max(xs) < max(px), "the platform is wider than the grid"


def test_single_cube_is_centred_on_the_platform():
    scene = pool_scene(1, 0, 0, 0)
    cube_x = points(scene.cubes[0].top)[0][0]
    plat = points(scene.platform.top)
    assert cube_x == plat[0][0] == plat[2][0]


def test_painting_order_is_back_to_front():
    scene = pool_scene(30, 0, 0, 0)
    bases = [points(c.left)[2][1] for c in scene.cubes]  # bottom vertex: depth on screen
    assert bases == sorted(bases)


@pytest.mark.parametrize("bad", [-5, None, "7", True, 2.5])
def test_bad_counts_are_zero(bad):
    scene = pool_scene(bad, bad, bad, bad)
    assert scene.cubes == [] and scene.link is None
    assert scene.caption == EMPTY_CAPTION
