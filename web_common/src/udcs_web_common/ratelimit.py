"""The BFF's own sign-in limiter.

The controller limits logins per `<client ip>|<username>`. Unless the BFF's address is in
the controller's `UDCS_TRUSTED_PROXIES` (W1; empty by default), the controller ignores the
BFF's X-Forwarded-For and sees every browser's sign-in as coming from the BFF's address.
An attacker exhausting attempts for a username would then lock that user out for everyone
signing in through this BFF. The BFF cannot fix the controller's key; what it can do is
refuse an attacker's attempts before they reach the controller:

* per (browser TCP peer, normalised username): `signin_attempts_per_minute` (10)
  attempts, successful or not, like the controller's own limiter;
* per browser TCP peer, any username: `signin_failures_per_ip_per_minute` (30), which
  stops one address from spraying many usernames. A successful sign-in is refunded, so
  a classroom behind one NAT address can sign in many users at once. Every attempt is
  counted when it is allowed (before the controller answers), so concurrent requests
  cannot all slip in before the first failure is recorded.

An attempt is counted against a window only when both windows allow it. The limiter runs
before the controller is asked, so the answer cannot depend on whether the user exists
or the password was right. The windows are sliding, in memory and per process
(`serve()` runs one worker). This alone is NOT a fix for the shared-IP lockout at the
controller: an attacker staying under the BFF's per-user limit still spends the
controller's budget for that username. Trusting the BFF at the controller
(`UDCS_TRUSTED_PROXIES`) closes that; this limiter stays as defence in depth.
"""

from __future__ import annotations

import threading
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass

MAX_KEYS = 100_000
_USERNAME_KEY_CHARS = 128


def normalise_username(username: str) -> str:
    """Same normalisation as the controller (`strip().lower()`), clipped so a hostile
    multi-kilobyte username cannot make a key large."""
    return username.strip().lower()[:_USERNAME_KEY_CHARS]


class SlidingWindow:
    """At most `limit` hits per `window_s` seconds per key. Not locked: the caller holds
    one lock across its check-then-record."""

    def __init__(self, limit: int, window_s: float, *, max_keys: int = MAX_KEYS) -> None:
        if limit < 1 or window_s <= 0:
            raise ValueError("limit must be >= 1 and window_s > 0")
        self.limit = limit
        self.window_s = window_s
        self._max_keys = max_keys
        self._hits: dict[str, deque[float]] = {}

    def _prune(self, key: str, now: float) -> deque[float] | None:
        hits = self._hits.get(key)
        if hits is None:
            return None
        while hits and hits[0] <= now - self.window_s:
            hits.popleft()
        if not hits:
            del self._hits[key]
            return None
        return hits

    def full(self, key: str, now: float) -> bool:
        hits = self._prune(key, now)
        return hits is not None and len(hits) >= self.limit

    def record(self, key: str, now: float) -> None:
        hits = self._hits.get(key)
        if hits is None:
            if len(self._hits) >= self._max_keys:
                self._evict(now)
            hits = self._hits[key] = deque()
        hits.append(now)

    def refund(self, key: str, stamp: float) -> None:
        """Remove one hit recorded at `stamp` (no-op if it already left the window)."""
        hits = self._hits.get(key)
        if hits is not None and stamp in hits:
            hits.remove(stamp)

    def _evict(self, now: float) -> None:
        for key in list(self._hits):
            self._prune(key, now)
        if len(self._hits) >= self._max_keys:
            # Memory safety wins over precision under a key-flooding attack.
            self._hits.clear()


@dataclass(frozen=True)
class Ticket:
    """One allowed attempt; hand it back to `succeeded` if the sign-in worked."""

    peer: str
    stamp: float


class SigninLimiter:
    def __init__(
        self, *, per_user: int, per_ip: int, clock: Callable[[], float], window_s: float = 60.0
    ) -> None:
        self._clock = clock
        self._per_user = SlidingWindow(per_user, window_s)
        self._per_ip = SlidingWindow(per_ip, window_s)
        self._lock = threading.Lock()

    def allow(self, peer: str, username: str) -> Ticket | None:
        """Count one sign-in attempt from `peer` for `username`, or return None if either
        window is already full (the attempt is then not counted and must not be sent
        on)."""
        user_key = f"{peer}|{normalise_username(username)}"
        with self._lock:
            now = self._clock()
            if self._per_ip.full(peer, now) or self._per_user.full(user_key, now):
                return None
            self._per_ip.record(peer, now)
            self._per_user.record(user_key, now)
            return Ticket(peer, now)

    def succeeded(self, ticket: Ticket) -> None:
        """The attempt signed someone in: it no longer counts against its address (it
        still counts against its username, like the controller's limiter)."""
        with self._lock:
            self._per_ip.refund(ticket.peer, ticket.stamp)
