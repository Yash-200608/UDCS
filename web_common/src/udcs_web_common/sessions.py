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

    def __repr__(self) -> str:
        return (
            f"Session(user={self.user.get('username')!r}, expires_at={self.expires_at!r}, "
            f"last_active={self.last_active!r})"
        )

    __str__ = __repr__


class SessionStore:
    def __init__(
        self,
        *,
        idle: timedelta,
        max_sessions: int,
        on_evict: Callable[[Session], None] | None = None,
    ) -> None:
        self.idle = idle
        self.max_sessions = max_sessions
        self._on_evict = on_evict
        self._sessions: dict[str, Session] = {}
        self._lock = threading.Lock()

    def __len__(self) -> int:
        with self._lock:
            return len(self._sessions)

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
        evicted: Session | None = None
        with self._lock:
            if len(self._sessions) >= self.max_sessions:
                oldest = min(self._sessions.values(), key=lambda s: s.last_active)
                evicted = self._sessions.pop(oldest.sid)
            self._sessions[session.sid] = session
        if evicted is not None:
            # Outside the lock: the callback logs the token out over the network.
            logger.warning(
                "session store full (%d); evicted the longest-idle session",
                self.max_sessions,
                extra={"user_id": str(evicted.user.get("id"))},
            )
            if self._on_evict is not None:
                self._on_evict(evicted)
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
            return self._sessions.pop(sid, None)

    def expired(self, now: datetime) -> list[Session]:
        """Remove and return every session that has ended (idle or controller expiry)."""
        with self._lock:
            ended = [s for s in self._sessions.values() if not self._live(s, now)]
            for session in ended:
                del self._sessions[session.sid]
            return ended

    def drain(self) -> list[Session]:
        """Remove and return every session (shutdown)."""
        with self._lock:
            sessions = list(self._sessions.values())
            self._sessions.clear()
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


def set_host_cookie(response: Response, name: str, value: str, *, max_age: int) -> None:
    """A `__Host-` cookie: Secure, HttpOnly, SameSite=Strict, Path=/ and no Domain."""
    response.set_cookie(
        name,
        value,
        max_age=max(0, max_age),
        path="/",
        secure=True,
        httponly=True,
        samesite="strict",
    )


def clear_host_cookie(response: Response, name: str) -> None:
    # The deletion must carry the same flags: browsers drop a __Host- Set-Cookie that
    # lacks Secure or Path=/, which would leave the old cookie in place.
    set_host_cookie(response, name, "", max_age=0)
