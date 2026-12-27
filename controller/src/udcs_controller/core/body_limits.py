"""Bounds on request bodies: how big, how many values, how slow, and how much at once.

FastAPI reads a whole body into memory, and parses it on the event loop, before any handler or
dependency runs. The bounds therefore sit here, in front of the application, and so does the
credential and permission check for the routes that may take more than the default.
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

from udcs_controller.auth.permissions import Permission
from udcs_controller.core.json_values import ValueCounter

logger = logging.getLogger("udcs.controller.limits")

_API = "/api/v1"
_KIB, _MIB = 2**10, 2**20
# Any route not listed below, and any path that is no route at all.
DEFAULT_BODY_LIMIT = 256 * _KIB  # an enrollment or inventory with every list full is ~120 KiB
# This much of each body is never charged to the shared budget, so heartbeats, sign-ins and
# ordinary requests cannot be refused because large uploads are in progress.
SMALL_BODY_BYTES = 64 * _KIB
# JSON values (see json_values) on any route that has no larger bound of its own: about
# 7 MiB once parsed. A full inventory is under 2,000.
DEFAULT_VALUE_LIMIT = 64 * _KIB
_RETRY_AFTER_SECONDS = 5


@dataclass(frozen=True)
class Route:
    method: str
    path: str  # below /api/v1; "{...}" matches one segment
    limit: str  # the name of a limit in `_limits`
    # Checked before a body over the default is read. It must name what the route's own
    # dependency asks for, which still decides who may do what (a test compares the two).
    credential: Literal["user", "node"] | None = None
    permission: Permission | None = None  # checked with a "user" credential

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
    Route("PUT", "/blobs/uploads/{upload_id}", "chunk", "user", Permission.SUBMIT_JOBS),
    Route("PUT", "/agent/blobs/uploads/{upload_id}", "chunk", "node"),
    Route("POST", "/packages", "manifest", "user", Permission.SUBMIT_JOBS),
    Route("PUT", "/agent/jobs/{job_id}/outputs", "outputs", "node"),
    Route(
        "POST", "/admin/nodes/{node_id}/exposure-audits", "audit", "user", Permission.MANAGE_NODES
    ),
    Route("POST", "/agent/jobs/sync", "report", "node"),  # 64 reports of 50 log lines each
    Route("PUT", "/agent/jobs/{job_id}/checkpoint", "report", "node"),  # 1 MiB as base64
]


def _limits(policy) -> dict[str, tuple[int, int | None]]:
    """(bytes, JSON values). Each leaves room for the largest body its schema and the policy
    allow; None for a body that is not parsed."""
    manifest_bytes = max(4 * _MIB, policy.max_manifest_bytes)
    # 4 per file (itself and its 3 members), 3 per requirement or lock entry (500 and 5000
    # at most), and the densest config, `[],[],...`, is 2 values in 3 bytes.
    files = max(policy.max_files, policy.max_environment_files)
    package = 4 * files + 3 * 5_500 + 2 * policy.max_config_bytes // 3 + 1
    outputs = 4 * policy.max_output_files
    audit = 6 * 200_000  # ExposureReport: 200,000 findings of 5 members
    other = 1_000  # the few members around those lists
    return {
        "sign_in": (8 * _KIB, DEFAULT_VALUE_LIMIT),
        "chunk": (policy.chunk_bytes, None),
        "manifest": (manifest_bytes, max(DEFAULT_VALUE_LIMIT, package + other)),
        "outputs": (manifest_bytes, max(DEFAULT_VALUE_LIMIT, outputs + other)),
        "audit": (manifest_bytes, audit + other),
        "report": (4 * _MIB, DEFAULT_VALUE_LIMIT),  # a full sync is about 12,000
    }


def largest_body(policy) -> int:
    return max(size for size, _ in _limits(policy).values())


def _route_for(scope) -> Route | None:
    for route in (*SMALL_ROUTES, *LARGE_ROUTES):
        if route.matches(scope["method"], scope["path"]):
            return route
    return None


class BodyLimitMiddleware:
    """For every request body:

    - **credential**: a route that may take more than `DEFAULT_BODY_LIMIT` has its credential
      and permission checked first, unless the declared length is within that default and
      the body could not hold more than the default number of values, or the route takes no
      more (then the defaults apply). `check_credential` raises what the route's
      own dependency would (401, 403), and nothing of the body is read;
    - **size**: per route, on the declared Content-Length first and then on the bytes as they
      arrive (413);
    - **values**: per route, how many JSON values the bytes can hold, counted as they arrive
      (413), so that no parser is handed more. A body that is parsed must be UTF-8 (400);
    - **time**: each wait for more may last `body_idle_timeout_seconds`, and all the waiting
      together that long plus the bytes received at `body_min_bytes_per_second` (408). Only
      time spent waiting for the client counts;
    - **total**: what all requests hold beyond their first `SMALL_BODY_BYTES` shares
      `body_buffer_bytes` (503 with Retry-After).
    """

    def __init__(
        self, app, *, check_credential: Callable[[dict, str, Permission | None], Awaitable[None]]
    ) -> None:
        self.app = app
        self.check_credential = check_credential
        self.charged = 0  # one event loop, so no lock

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        settings = scope["app"].state.settings
        route = _route_for(scope)
        limit, values = DEFAULT_BODY_LIMIT, DEFAULT_VALUE_LIMIT
        if route is not None:
            limit, values = _limits(settings.package_policy)[route.limit]
        declared = dict(scope["headers"]).get(b"content-length")
        if declared is not None and (not declared.isdigit() or int(declared) > limit):
            refusal = JSONResponse(
                {"detail": f"request body larger than {limit} bytes"}, status_code=413
            )
            await refusal(scope, receive, send)
            return
        if route is not None and route.credential is not None:
            small = declared is not None and int(declared) <= DEFAULT_BODY_LIMIT
            if small:
                # Enforced below on the bytes too: a chunked request's Content-Length does
                # not frame its body.
                limit = min(limit, DEFAULT_BODY_LIMIT)
            # A small body needs no query unless it could hold more values than any route
            # takes (at most one a byte) and this route allows them.
            if small and (
                values is None
                or values <= DEFAULT_VALUE_LIMIT
                or int(declared) <= DEFAULT_VALUE_LIMIT
            ):
                if values is not None:
                    values = min(values, DEFAULT_VALUE_LIMIT)
            else:
                try:
                    await self.check_credential(scope, route.credential, route.permission)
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
        counter = None if values is None else ValueCounter()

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
            body = message.get("body", b"")
            seen += len(body)
            if seen > limit:
                raise refuse(413, f"request body larger than {limit} bytes")
            if counter is not None:
                # json.loads also takes UTF-16 and UTF-32, in which a quote's byte can be
                # part of another character. Both put a NUL byte in every ASCII one.
                if b"\0" in body:
                    raise refuse(400, "request body must be UTF-8 JSON")
                if counter.feed(body) > values:
                    raise refuse(413, f"request body has more than {values} JSON values")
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
