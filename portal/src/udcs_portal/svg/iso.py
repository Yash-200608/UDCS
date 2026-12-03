"""The Home pool hero: an isometric platform of blocks, as integer SVG geometry.

Spec §3 and H10: blocks encode counts only (online, maintenance, offline), never a
machine, a lab or a location, and the viewer's "You" link ends at the platform, never
at a block. Above 64 machines each block stands for up to `bucket` machines.

Projection: 2:1 dimetric. Grid axis a (columns) runs down-right on screen, axis b
(rows) down-left: (a, b) -> (x, y) = ((a - b) * pitch, (a + b) * pitch / 2). A cube
whose top face is a rhombus `2w` wide and `w` tall stands `h` = 1.12 w high (a cube's
true proportions in this projection). Every coordinate is an int: base centres are
rounded once and every face offset is an int, so neighbouring faces share vertices.

`cubes` is in painting order (back to front); within that, statuses fill the grid
row-major in the order online, maintenance, offline.
"""

from __future__ import annotations

import math
from dataclasses import dataclass

VIEW_W = 640
VIEW_H = 360
VIEW_BOX = f"0 0 {VIEW_W} {VIEW_H}"
MAX_CUBES = 64
MAX_HALF_WIDTH = 40  # cube edges stay <= 48 px: rhombus edge 1.118 w, height 1.12 w
MIN_HALF_WIDTH = 6
# Platform and blocks fit this box; the "You" glyph sits to its left.
REGION = (128, 28, 616, 332)
YOU_X = 60
YOU_R = 14
PLATFORM_MARGIN = 0.85  # grid cells beyond the outer blocks (blocks reach 1/3 cell)
PITCH = 1.5  # grid pitch in half-widths: half a block of gap between neighbours
EMPTY_GRID = 3  # N = 0: an empty platform sized for 3 x 3

STATUSES = ("online", "maintenance", "offline")
CAPTION = "Blocks show counts, not physical machines or their locations."
EMPTY_CAPTION = "No lab computers have joined the pool yet."


@dataclass(frozen=True)
class Cube:
    """Three faces as SVG `points` strings. Also used for the platform slab."""

    top: str
    left: str
    right: str
    cls: str


@dataclass(frozen=True)
class Link:
    points: str  # polyline from the "You" glyph to the platform's left corner
    cls: str
    label: str


@dataclass(frozen=True)
class You:
    x: int
    y: int
    r: int


@dataclass(frozen=True)
class Scene:
    cubes: list[Cube]
    platform: Cube
    link: Link | None
    bucket: int  # machines per block (1 up to 64 machines)
    title: str
    desc: str  # the text alternative: exact counts, always
    caption: str
    you: You
    view_box: str = VIEW_BOX
    block_note: str | None = None  # "1 block = up to b machines" when bucketed


def _points(points: list[tuple[int, int]]) -> str:
    return " ".join(f"{x},{y}" for x, y in points)


def _plural(n: int, one: str, many: str) -> str:
    return f"{n} {one if n == 1 else many}"


class _Layout:
    def __init__(self, cols: int, rows: int, half_width: int) -> None:
        self.cols, self.rows = cols, rows
        self.w = half_width
        self.hh = half_width // 2
        self.h = round(half_width * 1.12)
        self.pitch = half_width * PITCH
        self.thickness = max(6, round(half_width * 0.3))

    def project(self, a: float, b: float) -> tuple[int, int]:
        return round((a - b) * self.pitch), round((a + b) * self.pitch / 2)

    def cell(self, index: int) -> tuple[float, float]:
        row, col = divmod(index, self.cols)
        return col - (self.cols - 1) / 2, row - (self.rows - 1) / 2

    def cube(self, base: tuple[int, int], dx: int, dy: int) -> list[list[tuple[int, int]]]:
        x, y = base[0] + dx, base[1] + dy
        w, hh, h = self.w, self.hh, self.h
        top = [(x, y - h - hh), (x + w, y - h), (x, y - h + hh), (x - w, y - h)]
        left = [(x - w, y - h), (x, y - h + hh), (x, y + hh), (x - w, y)]
        right = [(x, y - h + hh), (x + w, y - h), (x + w, y), (x, y + hh)]
        return [top, left, right]

    def platform(self, dx: int, dy: int) -> list[list[tuple[int, int]]]:
        ea = (self.cols - 1) / 2 + PLATFORM_MARGIN
        eb = (self.rows - 1) / 2 + PLATFORM_MARGIN
        back, right, front, left = (
            self.project(-ea, -eb),
            self.project(ea, -eb),
            self.project(ea, eb),
            self.project(-ea, eb),
        )
        back, right, front, left = ((p[0] + dx, p[1] + dy) for p in (back, right, front, left))
        t = self.thickness
        top = [back, right, front, left]
        side_left = [left, front, (front[0], front[1] + t), (left[0], left[1] + t)]
        side_right = [front, right, (right[0], right[1] + t), (front[0], front[1] + t)]
        return [top, side_left, side_right]


def _shapes(layout: _Layout, count: int, dx: int, dy: int) -> tuple[list, list]:
    bases = [layout.project(*layout.cell(i)) for i in range(count)]
    return [layout.cube(base, dx, dy) for base in bases], layout.platform(dx, dy)


def _bbox(shapes: list[list[list[tuple[int, int]]]]) -> tuple[int, int, int, int]:
    xs = [p[0] for faces in shapes for face in faces for p in face]
    ys = [p[1] for faces in shapes for face in faces for p in face]
    return min(xs), min(ys), max(xs), max(ys)


def _fit(cols: int, rows: int, count: int) -> tuple[_Layout, int, int]:
    """The largest even half-width whose drawing fits REGION, and the offset that
    centres it there."""
    x0, y0, x1, y1 = REGION
    half_width = MAX_HALF_WIDTH
    while True:
        layout = _Layout(cols, rows, half_width)
        cubes, platform = _shapes(layout, count, 0, 0)
        bx0, by0, bx1, by1 = _bbox([*cubes, platform])
        fits = bx1 - bx0 <= x1 - x0 and by1 - by0 <= y1 - y0
        if fits or half_width <= MIN_HALF_WIDTH:
            dx = (x0 + x1) // 2 - (bx0 + bx1) // 2
            dy = (y0 + y1) // 2 - (by0 + by1) // 2
            return layout, dx, dy
        half_width -= 2


def _clamp(n: object) -> int:
    return n if isinstance(n, int) and not isinstance(n, bool) and n > 0 else 0


def _desc(online: int, maintenance: int, offline: int, bucket: int, own_running: int) -> str:
    total = online + maintenance + offline
    if total == 0:
        text = "No lab computers have joined the pool yet."
    else:
        text = (
            f"{_plural(online, 'lab computer', 'lab computers')} online, "
            f"{maintenance} in maintenance and {offline} offline."
        )
        if bucket > 1:
            text += f" Each block stands for up to {bucket} computers."
    if own_running == 1:
        text += " One of your jobs is running in the pool."
    elif own_running > 1:
        text += f" {own_running} of your jobs are running in the pool."
    return text


def pool_scene(online: int, maintenance: int, offline: int, own_running: int) -> Scene:
    """The hero for these counts (negative or non-int counts are treated as 0)."""
    online, maintenance, offline = _clamp(online), _clamp(maintenance), _clamp(offline)
    own_running = _clamp(own_running)
    total = online + maintenance + offline
    bucket = max(1, math.ceil(total / MAX_CUBES))
    # Every status with at least one machine keeps at least one block.
    blocks = [math.ceil(n / bucket) for n in (online, maintenance, offline)]
    count = sum(blocks)
    side = math.ceil(math.sqrt(count)) if count else EMPTY_GRID
    cols, rows = side, (math.ceil(count / side) if count else EMPTY_GRID)

    layout, dx, dy = _fit(cols, rows, count)
    cube_faces, platform_faces = _shapes(layout, count, dx, dy)
    statuses = [s for s, n in zip(STATUSES, blocks, strict=True) for _ in range(n)]
    order = sorted(range(count), key=lambda i: (sum(divmod(i, cols)), i % cols))
    cubes = [
        Cube(*(_points(face) for face in cube_faces[i]), cls=f"cube cube--{statuses[i]}")
        for i in order
    ]
    platform = Cube(*(_points(face) for face in platform_faces), cls="platform")

    left_corner = platform_faces[0][3]
    you = You(YOU_X, min(VIEW_H - 2 * YOU_R, max(2 * YOU_R, left_corner[1])), YOU_R)
    link = None
    if own_running:
        link = Link(
            points=_points([(you.x + you.r + 6, you.y), left_corner]),
            cls="pool-link pool-link--live",
            label="Your work is running in the pool",
        )
    return Scene(
        cubes=cubes,
        platform=platform,
        link=link,
        bucket=bucket,
        title="UDCS pool",
        desc=_desc(online, maintenance, offline, bucket, own_running),
        caption=CAPTION if total else EMPTY_CAPTION,
        you=you,
        block_note=f"1 block = up to {bucket} machines" if bucket > 1 else None,
    )
