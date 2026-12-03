"""The BFF session: an opaque cookie in the browser, the controller token on the server.

`SessionStore` is in memory and process-local (R1: a restart signs everyone out, which
is why `serve()` always runs one worker). The browser only ever holds `sid`, a
`secrets.token_urlsafe(32)` value in a `__Host-` cookie; the controller's `udcs_s_`
token, the user record and the CSRF token stay here.

A session ends when it has been idle for `idle` or when the controller's own
`expires_at` passes, whichever is first. `get()` refuses an ended session at once but
leaves it in the store, so the idle sweep (`app.sweep`) still finds it and logs the
token out at the controller; nothing ends silently with a live controller token.
"""

from __future__ import annotations

import secrets
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from fastapi import Request
from starlette.responses import Response

from udcs_web_common.logging import get_logger

logger = get_logger("udcs.web.sessions")

# Requests carrying this header (htmx polling) do not refresh the idle timer (spec O6).
POLL_HEADER = "x-udcs-poll"


@dataclass(eq=False)
class Session:
    # repr=False on the secrets: a Session in a traceback or log line shows no token.
    sid: str = field(repr=False)
    token: str = field(repr=False)
    user: dict[str, Any]
    expires_at: datetime
    last_active: datetime
    csrf: str = field(repr=False)
    # Polling back-off state per live region (`polling.next_delay`); never shown or logged.
    poll: dict[str, tuple[float, str]] = field(default_factory=dict, repr=False)
    # Endpoints run in a thread pool, so concurrent polls share `poll` and the token
    # bucket below; `poll_lock` guards both.
    poll_lock: threading.Lock = field(default_factory=threading.Lock, repr=False, compare=False)
    poll_tokens: float | None = field(default=None, repr=False, compare=False)
    poll_stamp: float = field(default=0.0, repr=False, compare=False)
    # Id of this session's uploaded-project workspace (portal), or None. An opaque
    # random name, never a path; `SessionStore.ended_hooks` delete it when the session ends.
    workspace: str | None = field(default=None, repr=False, compare=False)

    def __repr__(self) -> str:
        return (
            f"Session(user={self.user.get('username')!r}, expires_at={self.expires_at!r}, "
            f"last_active={self.last_active!r})"
        )

    __str__ = __repr__


class SessionStore:
    """Bounded two ways, so one account cannot push everyone else out:

    * `max_per_user` sessions per user id: a new sign-in beyond it evicts that user's
      own longest-idle session (an ended one first);
    * `max_sessions` in total: a new sign-in evicts one session, an already ended
      (idle or controller-expired) one if there is any, else the longest-idle live one.

    Every eviction is logged and handed to `on_evict` (the app logs the token out).
    """

    def __init__(
        self,
        *,
        idle: timedelta,
        max_sessions: int,
        max_per_user: int = 5,
        on_evict: Callable[[Session], None] | None = None,
    ) -> None:
        self.idle = idle
        self.max_sessions = max_sessions
        self.max_per_user = max_per_user
        self._on_evict = on_evict
        # Called with each session that leaves the store for any reason (sign-out, idle
        # or expiry sweep, eviction, shutdown), outside the lock. A hook must not raise
        # (one that does is logged and skipped).
        self.ended_hooks: list[Callable[[Session], None]] = []
        self._sessions: dict[str, Session] = {}
        self._lock = threading.Lock()

    def __len__(self) -> int:
        with self._lock:
            return len(self._sessions)

    def _ended(self, sessions: list[Session]) -> None:
        for session in sessions:
            for hook in self.ended_hooks:
                try:
                    hook(session)
                except Exception:
                    logger.exception("session-ended hook failed")

    def _live(self, session: Session, now: datetime) -> bool:
        return now - session.last_active < self.idle and now < session.expires_at

    def create(
        self, token: str, user: dict[str, Any], expires_at: datetime, now: datetime
    ) -> Session:
        session = Session(
            sid=secrets.token_urlsafe(32),
            token=token,
            user=dict(user),
            expires_at=expires_at,
            last_active=now,
            csrf=secrets.token_urlsafe(32),
        )
        evicted: list[tuple[Session, str]] = []

        def victim(candidates: list[Session]) -> Session:
            # Ended sessions (live=False sorts first) before live ones, then longest idle.
            return min(candidates, key=lambda s: (self._live(s, now), s.last_active))

        with self._lock:
            user_id = user.get("id")
            if user_id is not None:
                own = [s for s in self._sessions.values() if s.user.get("id") == user_id]
                while len(own) >= self.max_per_user:
                    oldest = victim(own)
                    own.remove(oldest)
                    del self._sessions[oldest.sid]
                    evicted.append((oldest, f"per-user cap ({self.max_per_user}) reached"))
            if len(self._sessions) >= self.max_sessions:
                oldest = victim(list(self._sessions.values()))
                del self._sessions[oldest.sid]
                kind = "a live" if self._live(oldest, now) else "an ended"
                evicted.append((oldest, f"store full ({self.max_sessions}); {kind} session"))
            self._sessions[session.sid] = session
        # Outside the lock: the callback logs the token out over the network.
        self._ended([old for old, _ in evicted])
        for old, why in evicted:
            logger.warning("session evicted: %s", why, extra={"user_id": str(old.user.get("id"))})
            if self._on_evict is not None:
                self._on_evict(old)
        return session

    def get(self, sid: str | None, now: datetime, *, touch: bool) -> Session | None:
        if not sid:
            return None
        with self._lock:
            session = self._sessions.get(sid)
            if session is None or not self._live(session, now):
                return None
            if touch:
                session.last_active = now
            return session

    def drop(self, sid: str | None) -> Session | None:
        if not sid:
            return None
        with self._lock:
            session = self._sessions.pop(sid, None)
        if session is not None:
            self._ended([session])
        return session

    def expired(self, now: datetime) -> list[Session]:
        """Remove and return every session that has ended (idle or controller expiry)."""
        with self._lock:
            ended = [s for s in self._sessions.values() if not self._live(s, now)]
            for session in ended:
                del self._sessions[session.sid]
        self._ended(ended)
        return ended

    def drain(self) -> list[Session]:
        """Remove and return every session (shutdown)."""
        with self._lock:
            sessions = list(self._sessions.values())
            self._sessions.clear()
        self._ended(sessions)
        return sessions


# -- request helpers ---------------------------------------------------------------------


class SignInRequired(Exception):
    """Raised by `current_session` / `api_for`; errors.py turns it into a redirect."""


_NO_SESSION = object()


def get_session(request: Request) -> Session | None:
    """The request's live session, or None. Cached per request (in `scope["state"]`, so
    the CSRF dependency and the endpoint see the same answer)."""
    cached = getattr(request.state, "udcs_session", _NO_SESSION)
    if cached is not _NO_SESSION:
        return cached  # type: ignore[return-value]
    app = request.app
    sid = request.cookies.get(app.state.settings.cookie_name)
    touch = request.headers.get(POLL_HEADER) != "1"
    session = app.state.store.get(sid, app.state.clock(), touch=touch)
    request.state.udcs_session = session
    return session


def forget_session(request: Request) -> None:
    """Clear the per-request cache after sign-in or sign-out changed the session."""
    request.state.udcs_session = _NO_SESSION


def current_session(request: Request) -> Session:
    """FastAPI dependency: the live session, or a redirect to sign-in."""
    session = get_session(request)
    if session is None:
        raise SignInRequired
    return session


# -- cookies -----------------------------------------------------------------------------


def set_host_cookie(response: Response, name: str, value: str, *, max_age: int | None) -> None:
    """A `__Host-` cookie: Secure, HttpOnly, SameSite=Strict, Path=/ and no Domain.
    `max_age=None` makes it a browser-session cookie (no Max-Age, no Expires): the
    browser drops it when it closes; the server enforces idle and controller expiry."""
    response.set_cookie(
        name,
        value,
        max_age=None if max_age is None else max(0, max_age),
        path="/",
        secure=True,
        httponly=True,
        samesite="strict",
    )


def clear_host_cookie(response: Response, name: str) -> None:
    # The deletion must carry the same flags: browsers drop a __Host- Set-Cookie that
    # lacks Secure or Path=/, which would leave the old cookie in place.
    set_host_cookie(response, name, "", max_age=0)
