"""Correlation ids, access logging and common request helpers."""

from __future__ import annotations

import ipaddress
import logging
import re
import time
import uuid
from collections.abc import Awaitable, Callable, Sequence
from datetime import datetime
from typing import Annotated

from fastapi import Depends, Request, Response

from udcs_shared.logs import request_id_var

logger = logging.getLogger("udcs.controller.access")

_VALID_REQUEST_ID = re.compile(r"^[A-Za-z0-9._-]{1,64}$")

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


async def request_context_middleware(
    request: Request, call_next: Callable[[Request], Awaitable[Response]]
) -> Response:
    incoming = request.headers.get("x-request-id")
    request_id = incoming if incoming and _VALID_REQUEST_ID.match(incoming) else uuid.uuid4().hex
    token = request_id_var.set(request_id)
    started = time.perf_counter()
    status = 500
    try:
        response = await call_next(request)
        status = response.status_code
        response.headers["X-Request-ID"] = request_id
        return response
    finally:
        logger.info(
            "request",
            extra={
                "method": request.method,
                "path": request.url.path,
                "status": status,
                "duration_ms": round((time.perf_counter() - started) * 1000, 2),
                "client_ip": client_ip(request),
            },
        )
        request_id_var.reset(token)


def client_ip(request: Request) -> str | None:
    """The client's address: the TCP peer, or what a trusted proxy says it forwarded for.

    Used for the login and enrollment limiter keys, audit/session/node `client_ip` and
    the access log. With `trusted_proxies` empty (the default) this is the TCP peer
    exactly as the server reported it, and no header is read.

    When the peer is inside a trusted network, the X-Forwarded-For entries (several
    header lines are joined in order) are walked right to left: trusted entries are
    skipped and the first untrusted one is the answer, normalised (IPv4-mapped IPv6 is
    the IPv4 address). If an entry reached on that walk is not a bare IP address (a port,
    brackets, a zone id, an empty entry, `unknown`...) or every entry is trusted, the
    answer is the peer. Entries left of the answer are never read: anyone can put
    anything there. The RFC 7239 `Forwarded` header is deliberately ignored; the BFF
    sends X-Forwarded-For, and honouring two headers lets a client use whichever one the
    proxy did not overwrite.
    """
    peer = request.client.host if request.client else None
    settings = getattr(request.app.state, "settings", None)
    trusted = settings.trusted_proxies if settings is not None else None
    if not trusted or peer is None:
        return peer
    peer_address = _parse_ip(peer)
    if peer_address is None or not _is_trusted(peer_address, trusted):
        return peer
    lines = request.headers.getlist("x-forwarded-for")
    entries = [entry for line in lines for entry in line.split(",")]
    for entry in reversed(entries):
        address = _parse_ip(entry.strip(" \t"))  # optional whitespace (RFC 9110 lists)
        if address is None:
            return peer
        if not _is_trusted(address, trusted):
            return str(address)
    return peer


def _parse_ip(text: str) -> IPAddress | None:
    """A bare IPv4/IPv6 address, strictly (no port, brackets, zone id or leading zeros)."""
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return None
    if isinstance(address, ipaddress.IPv6Address):
        if address.scope_id is not None:
            return None
        if address.ipv4_mapped is not None:
            return address.ipv4_mapped
    return address


def _is_trusted(address: IPAddress, trusted: Sequence[IPNetwork]) -> bool:
    return any(address in network for network in trusted)


def get_now(request: Request) -> datetime:
    """The app's clock (injectable for tests); always timezone-aware UTC."""
    return request.app.state.clock()


Now = Annotated[datetime, Depends(get_now)]
