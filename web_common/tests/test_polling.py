"""Server-driven polling back-off: 2 -> 4 -> 8 -> 16 -> 30 s, reset on change, ±20%."""

from __future__ import annotations

import random

import pytest

from udcs_web_common.polling import MAX_KEYS, STEPS, STOP_POLLING_STATUS, next_delay


def mid() -> float:
    return 0.5  # no jitter


def test_sequence_caps_at_thirty_seconds():
    state: dict = {}
    delays = [next_delay(state, "job:1", "fp", rng=mid) for _ in range(7)]
    assert delays == [2.0, 4.0, 8.0, 16.0, 30.0, 30.0, 30.0]
    assert STEPS == (2.0, 4.0, 8.0, 16.0, 30.0)
    assert STOP_POLLING_STATUS == 286


def test_reset_on_fingerprint_change_and_keys_are_independent():
    state: dict = {}
    for _ in range(4):
        next_delay(state, "job:1", "a", rng=mid)
    assert next_delay(state, "job:2", "a", rng=mid) == 2.0
    assert next_delay(state, "job:1", "a", rng=mid) == 30.0
    assert next_delay(state, "job:1", "b", rng=mid) == 2.0
    assert next_delay(state, "job:1", "b", rng=mid) == 4.0


@pytest.mark.parametrize(("draw", "factor"), [(0.0, 0.8), (1.0, 1.2), (-3.0, 0.8), (7.0, 1.2)])
def test_jitter_bounds(draw, factor):
    state: dict = {}
    assert next_delay(state, "k", "fp", rng=lambda: draw) == round(2.0 * factor, 2)


def test_random_jitter_stays_within_twenty_percent():
    rng = random.Random(7)  # noqa: S311 -- seeded jitter source, not security
    state: dict = {}
    for i in range(500):
        fp = "same" if i % 50 else f"changed-{i}"
        delay = next_delay(state, "k", fp, rng=rng.random)
        step = state["k"][0]
        assert step in STEPS
        assert 0.8 * step - 0.01 <= delay <= 1.2 * step + 0.01


@pytest.mark.parametrize("corrupt", [None, "x", (1,), ("a", "fp"), (3.0, "other")])
def test_corrupt_state_starts_over(corrupt):
    state: dict = {"k": corrupt}
    assert next_delay(state, "k", "fp", rng=mid) == 2.0


def test_state_is_bounded_to_recent_keys():
    state: dict = {}
    for i in range(MAX_KEYS + 20):
        next_delay(state, f"job:{i}", "fp", rng=mid)
    assert len(state) == MAX_KEYS
    assert "job:0" not in state and f"job:{MAX_KEYS + 19}" in state


def test_concurrent_calls_on_one_state_never_raise():
    import threading

    from udcs_web_common.polling import next_delay as nd

    state: dict = {}
    lock = threading.Lock()
    errors: list[BaseException] = []

    def work(offset: int, with_lock: bool) -> None:
        try:
            for i in range(2000):
                nd(
                    state,
                    f"k{(i + offset) % 100}",
                    "fp",
                    rng=mid,
                    lock=lock if with_lock else None,
                )
        except BaseException as exc:  # noqa: BLE001 - the test reports any failure
            errors.append(exc)

    for with_lock in (True, False):
        threads = [threading.Thread(target=work, args=(n * 7, with_lock)) for n in (0, 1)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert errors == []
        assert len(state) <= MAX_KEYS
