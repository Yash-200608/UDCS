"""Server-driven polling back-off for htmx live regions.

Each partial response names its own next poll (`hx-trigger="load delay:{n}s"`). The
delay doubles while what the user sees stays the same (2 -> 4 -> 8 -> 16 -> 30 s) and
drops back to 2 s as soon as the view-model fingerprint changes, so an idle page costs
little and a changing one stays responsive. A ±20% jitter keeps many open tabs from
polling in lock step.

The caller keeps `state` (a per-session dict) and passes the same `key` for the same
live region (for example "job:<id>"). Only the un-jittered step is stored, so the
sequence itself is deterministic and only the returned value is randomised.
"""

from __future__ import annotations

import random
from collections.abc import Callable, MutableMapping
from contextlib import AbstractContextManager, nullcontext

from fastapi import Request

from udcs_web_common.sessions import current_session

# Request header every poll carries; such requests don't refresh the idle timer.
POLL_HEADER = "X-UDCS-Poll"
# htmx stops polling an element whose response has this status (terminal jobs).
STOP_POLLING_STATUS = 286

STEPS: tuple[float, ...] = (2.0, 4.0, 8.0, 16.0, 30.0)
JITTER = 0.2
# One session can have many regions (one per job viewed); keep the most recent only.
MAX_KEYS = 64


def _next_step(previous: float) -> float:
    for step in STEPS:
        if step > previous:
            return step
    return STEPS[-1]


def next_delay(
    state: MutableMapping[str, tuple[float, str]],
    key: str,
    fingerprint: str,
    *,
    rng: Callable[[], float] = random.random,
    lock: AbstractContextManager[object] | None = None,
) -> float:
    """Seconds until the next poll of region `key`, recording the step in `state`.

    The first poll and any poll whose fingerprint differs from the last one start at
    the first step; an unchanged fingerprint moves one step up, capped at the last.
    The result is the step times a factor in [0.8, 1.2], rounded to 0.01 s. Endpoints run
    in a thread pool, so callers pass the session's `poll_lock` as `lock`; the whole
    read-modify-write then runs under it (and uses pop, never `del`, regardless).
    """
    with lock if lock is not None else nullcontext():
        step = _advance(state, key, fingerprint)
    draw = min(1.0, max(0.0, float(rng())))
    return round(step * (1 + JITTER * (2 * draw - 1)), 2)


def _advance(state: MutableMapping[str, tuple[float, str]], key: str, fingerprint: str) -> float:
    previous = state.get(key)
    step = STEPS[0]
    if (
        isinstance(previous, tuple)
        and len(previous) == 2
        and isinstance(previous[0], int | float)
        and previous[1] == fingerprint
    ):
        step = _next_step(float(previous[0]))
    state.pop(key, None)  # re-insert: dict order then tracks recency for the bound below
    state[key] = (step, fingerprint)
    while len(state) > MAX_KEYS:
        try:
            state.pop(next(iter(state)), None)
        except (StopIteration, RuntimeError):  # emptied or resized by another thread
            break
    return step


class PollRateLimited(Exception):
    """A poll arrived faster than the session's bucket allows; answered with an empty 429."""


def poll_rate_limit(request: Request) -> None:
    """FastAPI dependency for poll routes: a per-session token bucket on the app clock.

    `poll_burst` tokens, refilled at `poll_rate_per_second`. Well-behaved htmx polling
    (one request per region every 2 s or slower) never exhausts it.
    """
    session = current_session(request)
    settings = request.app.state.settings
    now = request.app.state.clock().timestamp()
    with session.poll_lock:
        tokens = float(settings.poll_burst) if session.poll_tokens is None else session.poll_tokens
        tokens = min(
            float(settings.poll_burst),
            tokens + max(0.0, now - session.poll_stamp) * settings.poll_rate_per_second,
        )
        session.poll_stamp = now
        if tokens < 1.0:
            session.poll_tokens = tokens
            raise PollRateLimited
        session.poll_tokens = tokens - 1.0
