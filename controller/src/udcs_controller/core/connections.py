"""Connection limits for uvicorn, which `body_limits` cannot see: a client that has not
finished its headers never reaches the application.

uvicorn's `limit_concurrency` counts every open connection and it has no header timeout, so on
its own it lets silent connections lock everyone out, agent heartbeats included. Hence the
header timeout and the per-address cap here. Both rely on uvicorn's h11 protocol internals
(`cycle`, `flow`, `handle_events`, `on_response_complete`); test_request_limits.py covers them
over real sockets, so run it after upgrading uvicorn.

Not covered: a TLS connection still in its handshake is not yet a connection to uvicorn. It is
counted by neither limit, only cut off after the header timeout.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import sys
from collections import Counter

from uvicorn.protocols.http.h11_impl import H11Protocol

from udcs_controller.config import Settings
from udcs_controller.core.ratelimit import RateLimiter

logger = logging.getLogger("udcs.controller.limits")

# How long a closing connection may take to send what is left before it is torn down.
_CLOSE_GRACE_SECONDS = 30


def _address(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return None
    return getattr(address, "ipv4_mapped", None) or address


class GuardedProtocol(H11Protocol):
    header_timeout: float
    per_address: int
    exempt: list  # networks without a per-address cap
    exempt_this_host: bool
    open_by_address: Counter
    refusals: RateLimiter  # one log line per address per minute

    @classmethod
    def exempt_peer(cls, client: tuple, server: tuple | None) -> bool:
        address = _address(client[0])
        if address is None:
            return False
        if cls.exempt_this_host and (
            # This host by its own name has its LAN address at both ends, not loopback.
            address.is_loopback or (server is not None and _address(server[0]) == address)
        ):
            return True
        return any(address in network for network in cls.exempt)

    def connection_made(self, transport) -> None:
        self._header_timer: asyncio.TimerHandle | None = None
        self._abort_timer: asyncio.TimerHandle | None = None
        self._address: str | None = None
        super().connection_made(transport)
        if self.client is not None and not self.exempt_peer(self.client, self.server):
            host = self.client[0]
            if self.open_by_address[host] >= self.per_address:
                if self.refusals.allow(host):
                    extra = {"client_ip": host, "limit": self.per_address}
                    logger.warning("connection refused", extra=extra)
                transport.abort()
                return
            self._address = host
            self.open_by_address[host] += 1
        self._watch_headers()

    def connection_lost(self, exc) -> None:
        self._cancel_header_timer()
        if self._abort_timer is not None:
            self._abort_timer.cancel()
        if self._address is not None:
            self.open_by_address[self._address] -= 1
            if not self.open_by_address[self._address]:
                del self.open_by_address[self._address]
            self._address = None
        super().connection_lost(exc)

    def handle_events(self) -> None:
        super().handle_events()
        self._watch_headers()

    def on_response_complete(self) -> None:
        super().on_response_complete()
        self._watch_headers()

    def _watch_headers(self) -> None:
        """The timer runs whenever no request is being answered: from the connection (or the
        previous response) until the next request's headers are complete."""
        if self.cycle is not None and not self.cycle.response_complete:
            self._cancel_header_timer()
        elif self.transport.is_closing():
            self._finish_closing()
        elif self._header_timer is None:
            self._header_timer = self.loop.call_later(self.header_timeout, self._drop)

    def _drop(self) -> None:
        # Nothing was ever sent: abort, so a TLS client that ignores the close notice does not
        # keep its slot. After a response, close: it flushes what a slow reader has not taken.
        if self.cycle is None:
            self.transport.abort()
        else:
            self.transport.close()
            self._finish_closing()

    def _finish_closing(self) -> None:
        """uvicorn has closed the transport. Over TLS that never completes while reading is
        paused (an unread body does that), and `connection_lost`, which frees the slot, never
        comes. Read on, and give up after a grace period."""
        self._cancel_header_timer()
        self.flow.resume_reading()
        if self._abort_timer is None:
            self._abort_timer = self.loop.call_later(_CLOSE_GRACE_SECONDS, self.transport.abort)

    def _cancel_header_timer(self) -> None:
        if self._header_timer is not None:
            self._header_timer.cancel()
            self._header_timer = None


def _loop_factory(handshake_seconds: float) -> type[asyncio.AbstractEventLoop]:
    """uvicorn has no setting for the TLS handshake timeout (asyncio's own is 60 s), so the
    event loop it is given supplies one."""
    base = asyncio.ProactorEventLoop if sys.platform == "win32" else asyncio.SelectorEventLoop

    class _Loop(base):  # type: ignore[misc, valid-type]
        async def create_server(self, *args, **kwargs):
            if kwargs.get("ssl"):
                kwargs["ssl_handshake_timeout"] = handshake_seconds
            return await super().create_server(*args, **kwargs)

    return _Loop


def connection_options(settings: Settings, *, exempt_loopback: bool = True) -> dict:
    """Keyword arguments for `uvicorn.Config`. The web apps are exempt from the per-address
    cap (on this host automatically, elsewhere through UDCS_TRUSTED_PROXIES): all their users
    share one address."""
    protocol = type(
        "ControllerProtocol",
        (GuardedProtocol,),
        {
            "header_timeout": settings.header_timeout_seconds,
            "per_address": settings.max_connections_per_address,
            "exempt": list(settings.trusted_proxies),
            "exempt_this_host": exempt_loopback,
            "open_by_address": Counter(),
            "refusals": RateLimiter(1, 60),
        },
    )
    return {
        "http": protocol,
        "loop": _loop_factory(settings.header_timeout_seconds),
        "ws": "none",  # the controller has none, and an upgrade would leave this protocol
        "limit_concurrency": settings.max_connections,
    }
