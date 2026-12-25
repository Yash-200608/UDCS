"""Bounds on request bodies: how big, how slow, and how much at once.

FastAPI reads a whole body into memory, and parses it on the event loop, before any handler or
dependency runs. The bounds therefore sit here, in front of the application, and so does the
credential check for the routes that may take more than the default.
"""

from __future__ import annotations

import asyncio
import logging
import re
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Literal

from starlette.exceptions import HTTPException
from starlette.responses import JSONResponse

logger = logging.getLogger("udcs.controller.limits")

_API = "/api/v1"
_KIB, _MIB = 2**10, 2**20
# Any route not listed below, and any path that is no route at all.
DEFAULT_BODY_LIMIT = 256 * _KIB  # an enrollment or inventory with every list full is ~120 KiB
# This much of each body is never charged to the shared budget, so heartbeats, sign-ins and
# ordinary requests cannot be refused because large uploads are in progress.
SMALL_BODY_BYTES = 64 * _KIB
_RETRY_AFTER_SECONDS = 5


@dataclass(frozen=True)
class Route:
    method: str
    path: str  # below /api/v1; "{...}" matches one segment
    limit: str  # the name of a limit in `_limits`
    # Checked before a body over the default is read. It must name what the route's own
    # dependency asks for, which still decides who may do what (a test compares the two).
    credential: Literal["user", "node"] | None = None

    def matches(self, method: str, path: str) -> bool:
        pattern = re.sub(r"\\\{[^/]*?\\\}", "[^/]+", re.escape(_API + self.path))
        # "$", as the router itself has it: it also matches before a final newline, so
        # fullmatch would let "/auth/login%0A" reach the handler under the default limit.
        return method == self.method and re.match(f"{pattern}$", path) is not None


SMALL_ROUTES = [  # reachable without any credential, and tiny by nature
    Route("POST", "/auth/login", "sign_in"),
    Route("POST", "/setup/first-admin", "sign_in"),
]
LARGE_ROUTES = [
    Route("PUT", "/blobs/uploads/{upload_id}", "chunk", "user"),
    Route("PUT", "/agent/blobs/uploads/{upload_id}", "chunk", "node"),
    Route("POST", "/packages", "manifest", "user"),
    Route("PUT", "/agent/jobs/{job_id}/outputs", "manifest", "node"),
    Route("POST", "/admin/nodes/{node_id}/exposure-audits", "manifest", "user"),
    Route("POST", "/agent/jobs/sync", "report", "node"),  # 64 reports of 50 log lines each
    Route("PUT", "/agent/jobs/{job_id}/checkpoint", "report", "node"),  # 1 MiB as base64
]


def _limits(policy) -> dict[str, int]:
    return {
        "sign_in": 8 * _KIB,
        "chunk": policy.chunk_bytes,
        "manifest": max(4 * _MIB, policy.max_manifest_bytes),
        "report": 4 * _MIB,
    }


def largest_body(policy) -> int:
    return max(_limits(policy).values())


def _route_for(scope) -> Route | None:
    for route in (*SMALL_ROUTES, *LARGE_ROUTES):
        if route.matches(scope["method"], scope["path"]):
            return route
    return None


class BodyLimitMiddleware:
    """For every request body:

    - **credential**: a route that may take more than `DEFAULT_BODY_LIMIT` has its credential
      checked first, unless the declared length is within that default (then the default
      applies). `check_credential` raises what the route's own dependency would (401, 403),
      and nothing of the body is read;
    - **size**: per route, on the declared Content-Length first and then on the bytes as they
      arrive (413);
    - **time**: each wait for more may last `body_idle_timeout_seconds`, and all the waiting
      together that long plus the bytes received at `body_min_bytes_per_second` (408). Only
      time spent waiting for the client counts;
    - **total**: what all requests hold beyond their first `SMALL_BODY_BYTES` shares
      `body_buffer_bytes` (503 with Retry-After).
    """

    def __init__(self, app, *, check_credential: Callable[[dict, str], Awaitable[None]]) -> None:
        self.app = app
        self.check_credential = check_credential
        self.charged = 0  # one event loop, so no lock

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        settings = scope["app"].state.settings
        route = _route_for(scope)
        limit = _limits(settings.package_policy)[route.limit] if route else DEFAULT_BODY_LIMIT
        declared = dict(scope["headers"]).get(b"content-length")
        if declared is not None and (not declared.isdigit() or int(declared) > limit):
            refusal = JSONResponse(
                {"detail": f"request body larger than {limit} bytes"}, status_code=413
            )
            await refusal(scope, receive, send)
            return
        if route is not None and route.credential is not None:
            if declared is not None and int(declared) <= DEFAULT_BODY_LIMIT:
                # No more than any route takes, so not worth a query. Enforced below on the
                # bytes too: a chunked request's Content-Length does not frame its body.
                limit = min(limit, DEFAULT_BODY_LIMIT)
            else:
                try:
                    await self.check_credential(scope, route.credential)
                except HTTPException as exc:
                    # The server discards what still arrives, and drops the connection if
                    # that outlasts the header timeout.
                    refusal = JSONResponse(
                        {"detail": exc.detail}, status_code=exc.status_code, headers=exc.headers
                    )
                    await refusal(scope, receive, send)
                    return
        loop = asyncio.get_running_loop()
        seen = charge = 0
        waited = 0.0
        complete = False
        refusal: HTTPException | None = None

        def refuse(code: int, detail: str, headers: dict[str, str] | None = None):
            nonlocal charge, refusal
            # Freed now, not when this request ends: every other upload would otherwise find
            # the budget still full and be refused with it.
            self.charged -= charge
            charge = 0
            client = scope.get("client")
            logger.warning(
                "request body refused",
                extra={
                    "status": code,
                    "path": scope["path"],
                    "client_ip": client[0] if client else None,
                },
            )
            refusal = HTTPException(code, detail=detail, headers=headers)
            return refusal

        async def answer(message):
            # The exception's traceback holds the part of the body already read, and a client
            # that does not read its answers can stall the send for as long as it likes.
            if refusal is not None:
                refusal.__traceback__ = None
            await send(message)

        async def bounded():
            nonlocal seen, charge, waited, complete
            if complete:  # only a disconnect can follow, and a download may take hours
                return await receive()
            idle = settings.body_idle_timeout_seconds
            allowance = idle + seen / settings.body_min_bytes_per_second - waited
            started = loop.time()
            try:
                message = await asyncio.wait_for(receive(), max(0.0, min(idle, allowance)))
            except TimeoutError:
                close = {"Connection": "close"}
                raise refuse(408, "request body not received in time", close) from None
            waited += loop.time() - started
            if message["type"] != "http.request":
                return message
            complete = not message.get("more_body", False)
            seen += len(message.get("body", b""))
            if seen > limit:
                raise refuse(413, f"request body larger than {limit} bytes")
            extra = max(0, seen - SMALL_BODY_BYTES) - charge
            if extra > 0:
                if self.charged + extra > settings.body_buffer_bytes:
                    raise refuse(
                        503,
                        "the controller is busy with other uploads; try again",
                        {"Retry-After": str(_RETRY_AFTER_SECONDS)},
                    )
                charge += extra
                self.charged += extra
            return message

        try:
            await self.app(scope, bounded, answer)
        finally:
            self.charged -= charge
