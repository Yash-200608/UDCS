"""Clients must not be able to make the controller hold memory or sockets without bound.

Size per route, a read timeout, a shared budget for large bodies (all ASGI-level), and the
connection limits `serve` puts on uvicorn (real sockets).
"""

from __future__ import annotations

import asyncio
import gc
import json
import random
import re
import socket
import ssl
import threading
import time
import tracemalloc
import uuid
from collections.abc import Iterator
from typing import get_args, get_origin

import httpx
import pytest
import trustme
import uvicorn
from fastapi.routing import APIRoute, iter_route_contexts
from pydantic import BaseModel, FailFast, TypeAdapter, ValidationError
from sqlalchemy import func, select

from udcs_controller.audit.models import AuditEvent
from udcs_controller.auth.deps import get_auth_context
from udcs_controller.core.body_limits import (
    DEFAULT_BODY_LIMIT,
    LARGE_ROUTES,
    SMALL_BODY_BYTES,
    SMALL_ROUTES,
)
from udcs_controller.core.connections import connection_options
from udcs_controller.core.json_values import ValueCounter
from udcs_controller.core.security import hash_token
from udcs_controller.main import create_app
from udcs_controller.nodes.deps import get_current_node
from udcs_controller.nodes.models import Node
from udcs_controller.nodes.service import begin_credential_rotation
from udcs_shared.agent_api import PROTOCOL_VERSION

API = "/api/v1"
KIB, MIB = 2**10, 2**20
NO_ID = "00000000-0000-0000-0000-000000000000"


def _set(app, **update) -> None:
    app.state.settings = app.state.settings.model_copy(update=update)


# -- size per route ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("path", "size"),
    [
        ("/auth/login", 9 * KIB),
        ("/auth/login%0A", 9 * KIB),  # the router accepts a trailing newline, so must we
        ("/setup/first-admin", 9 * KIB),
        ("/agent/enroll", 257 * KIB),
        ("/jobs", 257 * KIB),  # no token: every other route is as cheap to flood as login
        ("/agent/heartbeat", 257 * KIB),
        ("/no/such/route", 257 * KIB),
    ],
)
def test_oversized_bodies_are_refused(client, path, size):
    response = client.post(f"{API}{path}", content=b" " * size)
    assert response.status_code == 413


@pytest.mark.parametrize(
    ("method", "path", "size"),
    [
        ("POST", "/packages", 5 * MIB),
        ("PUT", "/agent/jobs/00000000-0000-0000-0000-000000000000/outputs", 5 * MIB),
        ("POST", "/admin/nodes/00000000-0000-0000-0000-000000000000/exposure-audits", 5 * MIB),
        ("POST", "/agent/jobs/sync", 3 * MIB),
        ("PUT", "/agent/jobs/00000000-0000-0000-0000-000000000000/checkpoint", 2 * MIB),
    ],
)
def test_routes_with_large_bodies_keep_their_room(
    client, admin_headers, enroll, method, path, size
):
    auth = enroll()[1] if path.startswith("/agent/") else admin_headers
    body = b'"' + b"x" * (size - 2) + b'"'
    response = client.request(
        method, f"{API}{path}", content=body, headers={"Content-Type": "application/json", **auth}
    )
    assert response.status_code not in (401, 403, 413), response.text


def test_every_listed_route_exists(app):
    """A renamed route must not silently fall back to the default limit."""
    routes = [
        (method.upper(), path) for path, item in app.openapi()["paths"].items() for method in item
    ]
    for pattern in [*SMALL_ROUTES, *LARGE_ROUTES]:
        assert any(pattern.matches(method, path) for method, path in routes), pattern


def test_a_maximal_ascii_inventory_still_enrolls(client, new_enrollment_key, inventory_factory):
    base = inventory_factory().model_dump(mode="json")
    base["disks"] = [{"mountpoint": "m" * 512, "filesystem": "f" * 64, "total_bytes": 1 << 60}] * 64
    base["network_interfaces"] = [
        {"name": "n" * 256, "is_up": True, "ipv4_addresses": ["255.255.255.255"] * 16}
    ] * 64
    response = client.post(
        f"{API}/agent/enroll",
        json={
            "enrollment_token": new_enrollment_key(),
            "protocol_version": 2,
            "inventory": base,
        },
    )
    assert response.status_code == 201, response.text


def test_an_undeclared_oversized_body_is_413(client):
    def chunks() -> Iterator[bytes]:  # no Content-Length: counted as it arrives
        for _ in range(3):
            yield b" " * (4 * KIB)

    response = client.post(f"{API}/auth/login", content=chunks())
    assert response.status_code == 413


# -- read timeout and budget (ASGI level) -----------------------------------------------------


class _Sender:
    """A client that sends `pieces` as (delay_seconds, bytes) and then either ends the body
    or says nothing more for ever."""

    def __init__(self, pieces, *, finish: bool) -> None:
        self.pieces = list(pieces)
        self.finish = finish

    async def __call__(self) -> dict:
        if not self.pieces:
            await asyncio.Event().wait()
        delay, data = self.pieces.pop(0)
        await asyncio.sleep(delay)
        more = bool(self.pieces) or not self.finish
        return {"type": "http.request", "body": data, "more_body": more}


async def _call(app, path: str, sender, *, method="POST", declared=None, auth=None) -> dict:
    headers = [(b"content-type", b"application/json")]
    headers += [(k.lower().encode(), v.encode()) for k, v in (auth or {}).items()]
    if declared is not None:
        headers.append((b"content-length", str(declared).encode()))
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": f"{API}{path}",
        "raw_path": f"{API}{path}".encode(),
        "root_path": "",
        "query_string": b"",
        "headers": headers,
        "client": ("10.0.0.9", 50000),
        "server": ("testserver", 80),
    }
    answer: dict = {"status": None, "headers": {}}

    async def send(message) -> None:
        if message["type"] == "http.response.start":
            answer["status"] = message["status"]
            answer["headers"] = {k.decode().lower(): v.decode() for k, v in message["headers"]}

    await asyncio.wait_for(app(scope, sender, send), timeout=10)
    return answer


def _login_body() -> bytes:
    return json.dumps({"username": "nobody", "password": "wrong-password"}).encode()


def test_a_body_that_stops_arriving_is_408(app):
    _set(app, body_idle_timeout_seconds=0.3)
    answer = asyncio.run(
        _call(app, "/auth/login", _Sender([(0, b'{"user')], finish=False), declared=100)
    )
    assert answer["status"] == 408
    assert answer["headers"]["connection"] == "close"


def test_a_trickled_body_is_408(app):
    """Always inside the idle timeout, but far below the minimum rate."""
    _set(app, body_idle_timeout_seconds=0.5, body_min_bytes_per_second=10_000)
    sender = _Sender([(0.1, b" ")] * 100, finish=False)
    started = time.monotonic()
    answer = asyncio.run(_call(app, "/auth/login", sender, declared=1000))
    assert answer["status"] == 408
    assert time.monotonic() - started < 3


def test_a_slow_but_steady_body_is_read_to_the_end(app):
    """Takes several times the idle timeout in all, above the minimum rate throughout."""
    _set(app, body_idle_timeout_seconds=0.5, body_min_bytes_per_second=100)
    body = _login_body().ljust(1000)
    pieces = [(0.15, body[i : i + 100]) for i in range(0, 1000, 100)]
    answer = asyncio.run(_call(app, "/auth/login", _Sender(pieces, finish=True), declared=1000))
    assert answer["status"] == 401  # received, parsed and refused on its merits


def test_waiting_for_disconnect_after_the_body_is_not_timed_out():
    """Streaming responses keep calling receive() while they send; a slow download must
    outlive the body timeout."""
    from starlette.types import Receive, Scope, Send

    from udcs_controller.core.body_limits import BodyLimitMiddleware

    seen: list[str] = []

    async def inner(scope: Scope, receive: Receive, send: Send) -> None:
        await receive()
        try:
            await asyncio.wait_for(receive(), timeout=0.6)
        except TimeoutError:
            seen.append("still waiting")

    class _App:
        class state:
            class settings:
                body_idle_timeout_seconds = 0.2
                body_min_bytes_per_second = 1
                body_buffer_bytes = 64 * MIB

                class package_policy:
                    chunk_bytes = 8 * MIB
                    max_manifest_bytes = 16 * MIB

    async def run() -> None:
        scope = {"type": "http", "method": "GET", "path": "/x", "headers": [], "app": _App}
        limited = BodyLimitMiddleware(inner, check_credential=None)  # not a gated route
        await limited(scope, _Sender([(0, b"")], finish=True), None)

    asyncio.run(run())
    assert seen == ["still waiting"]


def _tight_budget(app) -> None:
    policy = {"chunk_bytes": 64 * KIB, "max_manifest_bytes": 1024}
    _set(
        app,
        package_policy_json=json.dumps(policy),
        body_buffer_bytes=4 * MIB,
        body_idle_timeout_seconds=1.0,
    )


def test_large_bodies_share_one_budget(app, student_headers):
    _tight_budget(app)
    three = b" " * (3 * MIB)

    async def run():
        def upload(finish: bool, **kwargs):
            sender = _Sender([(0, three)], finish=finish)
            return _call(app, "/packages", sender, auth=student_headers, **kwargs)

        holder = asyncio.create_task(upload(False, declared=4 * MIB))
        await asyncio.sleep(0.2)
        refused = await upload(True)
        # Small requests (heartbeats, logins) never touch the budget.
        small = await _call(app, "/auth/login", _Sender([(0, _login_body())], finish=True))
        stalled = await holder
        # The holder is gone, so its bytes are free again.
        again = await upload(True)
        return refused, small, stalled, again

    refused, small, stalled, again = asyncio.run(run())
    assert refused["status"] == 503 and int(refused["headers"]["retry-after"]) > 0
    assert small["status"] == 401
    assert stalled["status"] == 408
    assert again["status"] not in (401, 408, 413, 503)


def test_overload_refuses_only_what_does_not_fit(app, student_headers):
    """Uploads that arrive together must not all be refused: a refused one frees its share at
    once, so as many as the budget holds get through."""
    _tight_budget(app)
    pieces = [(0, b" " * (256 * KIB))] * 8  # back to back; 2 MiB each, so 4 MiB holds two

    async def run():
        # Their credential checks finish at different times; all must be let in before any
        # sends, or the early ones are done before the late ones arrive.
        together = asyncio.Barrier(8)

        def upload():
            sender = _Sender(pieces, finish=True)
            waiting = True

            async def receive() -> dict:
                nonlocal waiting
                if waiting:
                    waiting = False
                    await together.wait()
                return await sender()

            return _call(app, "/packages", receive, auth=student_headers)

        answers = await asyncio.gather(*(upload() for _ in range(8)))
        return [answer["status"] for answer in answers]

    statuses = asyncio.run(run())
    assert statuses.count(503) == 6, statuses


def test_a_refused_body_is_freed_while_its_answer_waits(app, student_headers):
    """What is no longer counted must no longer be held, even when the client does not read
    the refusal."""
    _tight_budget(app)

    async def run():
        sender = _Sender([(0, b" " * MIB)], finish=False)
        holder = asyncio.create_task(
            _call(app, "/packages", sender, declared=4 * MIB, auth=student_headers)
        )
        await asyncio.sleep(0.2)
        answering = asyncio.Event()

        async def receive() -> dict:  # new bytes each time, so that the trace sees them
            await asyncio.sleep(0)
            return {"type": "http.request", "body": bytes(256 * KIB), "more_body": True}

        async def never_read(message) -> None:
            answering.set()
            await asyncio.Event().wait()

        scope = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": "POST",
            "scheme": "http",
            "path": f"{API}/packages",
            "raw_path": f"{API}/packages".encode(),
            "root_path": "",
            "query_string": b"",
            "headers": [
                (b"content-type", b"application/json"),
                (b"authorization", student_headers["Authorization"].encode()),
            ],
            "client": ("10.0.0.9", 50000),
            "server": ("testserver", 80),
        }
        tracemalloc.start()
        try:
            refused = asyncio.create_task(app(scope, receive, never_read))
            await asyncio.wait_for(answering.wait(), timeout=10)
            gc.collect()
            held = tracemalloc.get_traced_memory()[0]
        finally:
            tracemalloc.stop()
        refused.cancel()
        holder.cancel()
        await asyncio.gather(refused, holder, return_exceptions=True)
        return held

    assert asyncio.run(run()) < MIB  # it had sent 3 MiB when it was refused


def test_the_budget_must_fit_the_largest_body(settings):
    with pytest.raises(ValueError, match="UDCS_BODY_BUFFER_BYTES"):
        create_app(settings.model_copy(update={"body_buffer_bytes": 8 * MIB}))


def test_small_bodies_are_not_charged():
    assert SMALL_BODY_BYTES >= 32 * KIB  # heartbeats and syncs from a healthy node


# -- credential before a large body -----------------------------------------------------------

LARGE = DEFAULT_BODY_LIMIT + 1  # the smallest body that needs a credential first


class _Body:
    """A client that counts how often its body is asked for."""

    def __init__(self) -> None:
        self.reads = 0

    async def __call__(self) -> dict:
        self.reads += 1
        return {"type": "http.request", "body": b" ", "more_body": False}


def _send(app, path: str, *, auth=None, method="POST", declared=LARGE) -> tuple[dict, int]:
    body = _Body()
    answer = asyncio.run(_call(app, path, body, method=method, declared=declared, auth=auth))
    return answer, body.reads


def _bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


@pytest.mark.parametrize("route", LARGE_ROUTES, ids=lambda r: f"{r.method} {r.path}")
@pytest.mark.parametrize("declared", [LARGE, None], ids=["declared", "chunked"])
def test_without_a_credential_a_large_body_is_not_read(app, route, declared):
    path = re.sub(r"\{[^}]*\}", NO_ID, route.path)
    answer, reads = _send(app, path, method=route.method, declared=declared)
    assert answer["status"] == 401
    assert answer["headers"]["www-authenticate"] == "Bearer"
    assert reads == 0


def test_a_small_declared_length_does_not_buy_a_large_body_without_a_credential(app):
    """A small body is not worth a database query first, so it must stay small: a chunked
    request may declare any length it likes."""
    sender = _Sender([(0, b" " * MIB)], finish=True)
    answer = asyncio.run(_call(app, "/packages", sender, declared=10))
    assert answer["status"] == 413


def test_the_credential_asked_for_first_is_the_one_the_route_asks_for(app):
    """The pre-body check must follow the route's own dependency, or it is either a second,
    different rule or none."""

    def calls(dependant) -> Iterator[object]:
        for sub_dependant in dependant.dependencies:
            yield sub_dependant.call
            yield from calls(sub_dependant)

    schema = app.openapi()["paths"]  # every route is in it, however the routers are nested
    from udcs_controller.audit.router import router as audit_router
    from udcs_controller.jobs.agent_router import router as job_agent_router
    from udcs_controller.nodes.router import router as nodes_router
    from udcs_controller.packages.router import agent_router, router

    routes = [
        r
        for one in (router, agent_router, job_agent_router, nodes_router, audit_router)
        for r in one.routes
        if isinstance(r, APIRoute)
    ]
    for large in LARGE_ROUTES:
        assert API + large.path in schema
        route = next(r for r in routes if r.path == large.path and large.method in r.methods)
        used = set(calls(route.dependant))
        expected = {"node" if get_current_node in used else None}
        expected |= {"user" if get_auth_context in used else None}
        assert {large.credential} == expected - {None}, large
        # A dependency made by `require(...)` closes over the permission it asks for.
        required = [
            call.__closure__[0].cell_contents
            for call in used
            if getattr(call, "__qualname__", "").startswith("require.")
        ]
        assert required == ([large.permission] if large.permission else []), large


def test_a_dead_user_session_does_not_get_a_large_body_read(app, client, make_user, login, clock):
    make_user("alice")
    logged_out, expired = login("alice"), login("alice")
    assert client.post(f"{API}/auth/logout", headers=logged_out).status_code == 204
    for headers in (logged_out, _bearer("udcs_s_nonsense"), {"Authorization": "Basic YTpi"}):
        answer, reads = _send(app, "/packages", auth=headers)
        assert (answer["status"], reads) == (401, 0), headers
    clock.advance(days=30)
    answer, reads = _send(app, "/packages", auth=expired)
    assert (answer["status"], reads) == (401, 0)


def test_a_deactivated_users_session_does_not_get_a_large_body_read(
    app, client, admin_headers, make_user, login
):
    bob = make_user("bob")
    headers = login("bob")
    change = client.patch(
        f"{API}/admin/users/{bob.id}", headers=admin_headers, json={"is_active": False}
    )
    assert change.status_code == 200, change.text
    answer, reads = _send(app, "/packages", auth=headers)
    assert (answer["status"], reads) == (401, 0)


def test_each_kind_of_route_takes_only_its_own_credential(app, student_headers, enroll):
    node_headers = enroll()[1]
    for headers, path in ((node_headers, "/packages"), (student_headers, "/agent/jobs/sync")):
        answer, reads = _send(app, path, auth=headers)
        assert (answer["status"], reads) == (401, 0), path
    for headers, path in ((student_headers, "/packages"), (node_headers, "/agent/jobs/sync")):
        answer, reads = _send(app, path, auth=headers)
        assert reads > 0 and answer["status"] not in (401, 403), (path, answer)


def test_a_revoked_node_does_not_get_a_large_body_read(app, client, admin_headers, enroll):
    body, headers, _ = enroll()
    revoked = client.post(f"{API}/admin/nodes/{body['node_id']}/revoke", headers=admin_headers)
    assert revoked.status_code == 200, revoked.text
    answer, reads = _send(app, "/agent/jobs/sync", auth=headers)
    assert (answer["status"], reads) == (403, 0)


def _rotate(app, node_id: str) -> str:
    with app.state.sessionmaker() as db:
        credential = begin_credential_rotation(db.get(Node, uuid.UUID(node_id)))
        db.commit()
        return credential


def _pending_hash(app, node_id: str) -> str | None:
    with app.state.sessionmaker() as db:
        return db.get(Node, uuid.UUID(node_id)).pending_credential_hash


def test_checking_a_rotated_credential_first_does_not_promote_it(app, enroll):
    """Promotion and its audit record belong to the route; the pre-body check writes nothing."""
    node_id = enroll()[0]["node_id"]
    credential = _rotate(app, node_id)
    _set(app, body_idle_timeout_seconds=0.3)
    answer = asyncio.run(
        _call(
            app,
            "/agent/jobs/sync",
            _Sender([], finish=False),
            declared=LARGE,
            auth=_bearer(credential),
        )
    )
    assert answer["status"] == 408  # accepted by the check, then no body
    assert _pending_hash(app, node_id) == hash_token(credential)


def test_a_rotated_credential_is_promoted_once_by_a_large_sync(app, client, enroll):
    node_id = enroll()[0]["node_id"]
    credential = _rotate(app, node_id)
    sync = {
        "protocol_version": PROTOCOL_VERSION,
        "reports": [],
        "capacity": {"accept": False, "slots": 0, "kinds": [], "memory_available_mb": 0},
    }
    response = client.post(
        f"{API}/agent/jobs/sync",
        content=json.dumps(sync).ljust(LARGE),
        headers={"Content-Type": "application/json", **_bearer(credential)},
    )
    assert response.status_code == 200, response.text
    assert _pending_hash(app, node_id) is None
    with app.state.sessionmaker() as db:
        rotations = select(func.count()).where(AuditEvent.action == "node.credential_rotated")
        assert db.scalar(rotations) == 1


def test_no_database_connection_is_held_while_a_checked_body_arrives(app, student_headers):
    held: list[int] = []

    async def body() -> dict:
        held.append(app.state.engine.pool.checkedout())
        return {"type": "http.request", "body": b"{}", "more_body": False}

    asyncio.run(_call(app, "/packages", body, declared=LARGE, auth=student_headers))
    assert held and held[0] == 0


def test_a_slow_large_upload_with_a_credential_is_read_to_the_end(app, student_headers):
    _set(app, body_idle_timeout_seconds=0.5, body_min_bytes_per_second=100)
    pieces = [(0.15, b" " * (100 * KIB))] * 10
    answer = asyncio.run(
        _call(
            app,
            "/packages",
            _Sender(pieces, finish=True),
            declared=1000 * KIB,
            auth=student_headers,
        )
    )
    assert answer["status"] not in (401, 408, 413, 503), answer


# -- permission before a large body -----------------------------------------------------------


@pytest.mark.parametrize("declared", [LARGE, None], ids=["declared", "chunked"])
def test_without_the_permission_a_large_body_is_not_read(app, student_headers, declared):
    path = f"/admin/nodes/{NO_ID}/exposure-audits"
    answer, reads = _send(app, path, auth=student_headers, declared=declared)
    assert (answer["status"], reads) == (403, 0)


# -- number of JSON values, before parsing ----------------------------------------------------

JSON = {"Content-Type": "application/json"}


def _many(item: bytes, size: int) -> bytes:
    count = (size - 10) // (len(item) + 1)
    return b'{"a":[' + (item + b",") * (count - 1) + item + b"]}"


def _compact(data) -> bytes:
    return json.dumps(data, separators=(",", ":")).encode()


@pytest.mark.parametrize("item", [b"[]", b"{}", b'{"":0}'])
def test_a_body_of_countless_small_values_is_413(client, student_headers, item):
    response = client.post(
        f"{API}/packages", content=_many(item, 16 * MIB), headers={**JSON, **student_headers}
    )
    assert response.status_code == 413
    assert "JSON values" in response.json()["detail"]


def test_too_many_values_are_refused_as_they_arrive(app, student_headers):
    """Before the parser has anything, and without waiting for the rest."""
    _set(app, body_idle_timeout_seconds=0.5)
    sender = _Sender([(0, b"[" + b"[]," * 100_000)] * 3, finish=False)
    answer = asyncio.run(_call(app, "/packages", sender, auth=student_headers))
    assert answer["status"] == 413


# `/packages` allows more values, so there it is the credential that comes first (below).
@pytest.mark.parametrize("path", ["/agent/enroll", "/jobs"])
def test_a_body_within_the_default_size_is_bounded_in_values_too(client, path):
    response = client.post(f"{API}{path}", content=_many(b"[]", 200 * KIB), headers=JSON)
    assert response.status_code == 413


# `\\` and `\"` are one character each inside a string. Split at every position, as a
# socket may split them: counting must neither lose nor invent the end of a string.
_STRUCTURE = b"[]," * 70_000
_AFTER_A_STRING = b'{"s":"a\\\\","t":"\\\\\\"","a":[' + _STRUCTURE + b"[]]}"
_INSIDE_A_STRING = b'{"s":"a\\\\","t":"\\\\\\"' + _STRUCTURE + b'"}'


@pytest.mark.parametrize("cut", range(1, 24))
@pytest.mark.parametrize(("body", "refused"), [(_AFTER_A_STRING, True), (_INSIDE_A_STRING, False)])
def test_escapes_split_between_reads(app, cut, body, refused):
    json.loads(body)  # the bytes above are the JSON they claim to be
    sender = _Sender([(0, body[:cut]), (0, body[cut:])], finish=True)
    answer = asyncio.run(_call(app, "/jobs", sender))
    assert (answer["status"] == 413) is refused, answer


@pytest.mark.parametrize("encoding", ["utf-16", "utf-16-le", "utf-32"])
def test_a_body_that_is_not_utf8_is_400(client, encoding):
    """json.loads also takes UTF-16 and UTF-32, where the byte of a quote can be part of an
    ordinary character (U+2200): counted as bytes, everything after it would be "in a string"."""
    text = '{"s":"\u2200","a":[' + "[]," * 20_000 + "[]]}"
    response = client.post(f"{API}/jobs", content=text.encode(encoding), headers=JSON)
    assert response.status_code == 400


def test_the_count_matches_what_the_parser_builds():
    """Random documents with awkward strings, split at random places."""
    rng = random.Random(66)  # noqa: S311  (repeatable test data, not a secret)
    awkward = ["", "a", '"', "\\", '\\"', ",", "[{", "\u2200", "\U0001f600", "\n", "\x01"]

    def string() -> str:
        return "".join(rng.choices(awkward, k=rng.randrange(6)))

    def document(depth: int):
        kind = rng.randrange(5 if depth < 4 else 3)
        if kind < 3:
            return [string(), 1.5, None][kind]
        items = [document(depth + 1) for _ in range(rng.randrange(5))]
        return items if kind == 3 else {f"{i}{string()}": v for i, v in enumerate(items)}

    def separators(value) -> int:  # one per container, and one between its members
        if not isinstance(value, list | dict):
            return 0
        members = value.values() if isinstance(value, dict) else value
        return 1 + max(0, len(value) - 1) + sum(map(separators, members))

    for _ in range(500):
        value = document(0)
        body = json.dumps(value, ensure_ascii=rng.random() < 0.5).encode()
        counter, start = ValueCounter(), 0
        while start < len(body):
            end = start + rng.randrange(1, 9)
            counter.feed(body[start:end])
            start = end
        assert counter.count == separators(value), body


# -- what a refused body costs ----------------------------------------------------------------


def test_a_422_does_not_echo_the_body(client):
    """Each error used to carry its input, and a missing member's input is the whole
    object: the same document encoded once per missing member."""
    secret = "hunter2-" * 1000
    response = client.post(f"{API}/auth/login", json={"password": secret})
    assert response.status_code == 422
    assert secret not in response.text
    assert all(set(error) == {"type", "loc", "msg"} for error in response.json()["detail"])


def test_a_422_lists_few_errors(client):
    body = {f"k{i}": 0 for i in range(500)}
    response = client.post(f"{API}/agent/enroll", json=body)
    assert response.status_code == 422
    assert 0 < len(response.json()["detail"]) <= 20


def _request_models(app) -> Iterator[type[BaseModel]]:
    """Every model any route validates a body against, nested ones included."""

    def walk(annotation) -> Iterator[type[BaseModel]]:
        if isinstance(annotation, type) and issubclass(annotation, BaseModel):
            yield annotation
            for field in annotation.model_fields.values():
                yield from walk(field.annotation)
        for argument in get_args(annotation):
            yield from walk(argument)

    found = set()
    for route in iter_route_contexts(app.routes):
        if getattr(route, "body_field", None) is not None:
            found.update(walk(route.body_field.field_info.annotation))
    assert len(found) > 20, found  # the walk itself still works
    yield from found


def test_no_request_model_makes_an_error_for_each_unknown_member(app):
    body = {f"k{i}": 0 for i in range(2000)}
    for model in _request_models(app):
        try:
            TypeAdapter(model).validate_python(body)
        except ValidationError as exc:
            assert exc.error_count() <= 40, model


def test_every_list_in_a_request_model_stops_at_its_first_bad_item(app):
    """`max_length` only stops a list that is too long. Within it, lists in lists multiply."""

    def is_list(annotation) -> bool:
        return get_origin(annotation) is list or any(map(is_list, get_args(annotation)))

    slow = [
        f"{model.__name__}.{name}"
        for model in _request_models(app)
        for name, field in model.model_fields.items()
        if is_list(field.annotation) and not any(isinstance(m, FailFast) for m in field.metadata)
    ]
    assert slow == []


# The largest bodies the schemas and the default policy allow. Punctuation in their strings
# (registry GUIDs, log lines, file names) is not structure and must not be counted.


def _files(count: int) -> list[dict]:
    return [
        {"path": f"Lib/p{i:06d}/[a],{{b}},c,d.py", "sha256": "a" * 64, "size": 1}
        for i in range(count)
    ]


# As many values as 64 KiB of config can hold: flat, and at its densest, `[],[],...`.
_CONFIGS = [{"k": [0] * 32_000}, {"k": [[]] * 21_800}]


def _environment(files: int, config: dict = _CONFIGS[0]) -> dict:
    return {
        "schema_version": 1,
        "kind": "environment",
        "name": "torch",
        "version": "1",
        "platform": "win_amd64",
        "files": _files(files),
        "lock": [{"name": f"p{i}", "version": "1.0"} for i in range(5000)],
        "config": config,
    }


@pytest.mark.parametrize("config", _CONFIGS, ids=["flat", "dense"])
def test_a_maximal_environment_manifest_is_read(client, student_headers, config):
    response = client.post(
        f"{API}/packages",
        content=_compact(_environment(50_000, config)),
        headers={**JSON, **student_headers},
    )
    # Registration then refuses it, its blobs never having been uploaded.
    assert response.status_code not in (401, 403, 413), response.text
    assert "upload" in response.json()["detail"], response.text


def test_the_bound_follows_the_package_policy(app, client, student_headers):
    _set(app, package_policy_json=json.dumps({"max_environment_files": 100_000}))
    response = client.post(
        f"{API}/packages",
        content=_compact(_environment(100_000)),
        headers={**JSON, **student_headers},
    )
    assert response.status_code != 413, response.text


def test_a_raised_config_limit_leaves_room_for_the_densest_config(app, client, student_headers):
    policy = {"max_files": 1000, "max_environment_files": 1000, "max_config_bytes": MIB}
    _set(app, package_policy_json=json.dumps(policy))
    manifest = _environment(1000, {"k": [[]] * 349_000})
    response = client.post(
        f"{API}/packages", content=_compact(manifest), headers={**JSON, **student_headers}
    )
    assert response.status_code != 413, response.text


def test_a_maximal_output_manifest_is_read(client, enroll):
    body = {"attempt": 1, "files": _files(10_000)}
    response = client.put(
        f"{API}/agent/jobs/{NO_ID}/outputs",
        content=_compact(body),
        headers={**JSON, **enroll()[1]},
    )
    assert response.status_code not in (401, 403, 413, 422), response.text


def test_a_maximal_exposure_audit_is_read(client, admin_headers):
    finding = {
        "category": "pipe",
        "target": "{,}",
        "access": "list",
        "sensitive": False,
        "detail": "",
    }
    report = {
        "generated_at": "2026-01-05T09:00:00Z",
        "hostname": "lab-b-07",
        "os_release": "11",
        "os_version": "10.0.26300",
        "build": 26300,
        "agent_version": "1",
        "runner": "SYSTEM",
        "appcontainer": True,
        "integrity_rid": 4096,
        "findings": [finding] * 200_000,
    }
    response = client.post(
        f"{API}/admin/nodes/{NO_ID}/exposure-audits",
        content=_compact(report),
        headers={**JSON, **admin_headers},
    )
    assert response.status_code == 404, response.text  # read and valid; there is no such node


def test_a_maximal_job_sync_is_read(client, enroll):
    line = {"age_seconds": 1.5, "message": "[{," * 66}
    report = {
        "job_id": NO_ID,
        "attempt": 1,
        "state": "running",
        "units_done": 1,
        "cpu_seconds": 1.5,
        "memory_bytes": 1,
        "failure": "workload",
        "error": "{,}" * 100,
        "logs": [line] * 50,
    }
    body = {
        "protocol_version": PROTOCOL_VERSION,
        "reports": [report] * 64,
        "capacity": {"accept": False, "slots": 0, "kinds": [], "memory_available_mb": 0},
    }
    response = client.post(
        f"{API}/agent/jobs/sync", content=_compact(body), headers={**JSON, **enroll()[1]}
    )
    assert response.status_code == 200, response.text


# -- connections (real sockets) ---------------------------------------------------------------


@pytest.fixture
def serve(app, tmp_path):
    """Run the app under uvicorn with the options `udcs-controller serve` uses."""
    running: list[tuple[uvicorn.Server, threading.Thread]] = []
    opened: list[socket.socket] = []

    def _start(*, exempt_loopback: bool = True, tls: bool = False, **settings):
        _set(app, **settings)
        files, context = {}, None
        if tls:  # as in production: the protocol then sits behind asyncio's TLS layer
            authority = trustme.CA()
            certificate = authority.issue_cert("127.0.0.1")
            cert, key = tmp_path / "c.pem", tmp_path / "k.pem"
            certificate.cert_chain_pems[0].write_to_path(cert)
            certificate.private_key_pem.write_to_path(key)
            files = {"ssl_certfile": str(cert), "ssl_keyfile": str(key)}
            context = ssl.create_default_context()
            authority.configure_trust(context)
        options = connection_options(app.state.settings, exempt_loopback=exempt_loopback)
        config = uvicorn.Config(
            app,
            host="127.0.0.1",
            port=0,
            log_config=None,
            access_log=False,
            lifespan="off",
            **files,
            **options,
        )
        server = uvicorn.Server(config)
        thread = threading.Thread(target=server.run, daemon=True)
        thread.start()
        deadline = time.monotonic() + 10
        while not server.started:
            assert time.monotonic() < deadline, "server did not start"
            time.sleep(0.02)
        running.append((server, thread))
        port = server.servers[0].sockets[0].getsockname()[1]

        def connect(data: bytes = b"", *, handshake: bool = True) -> socket.socket:
            sock = socket.create_connection(("127.0.0.1", port), timeout=5)
            if context is not None and handshake:
                sock = context.wrap_socket(sock, server_hostname="127.0.0.1")
            opened.append(sock)
            if data:
                sock.sendall(data)
            return sock

        _start.server, _start.protocol, _start.tls = server, options["http"], context
        return connect, f"http{'s' if tls else ''}://127.0.0.1:{port}"

    yield _start
    for sock in opened:
        sock.close()
    for server, thread in running:
        server.should_exit = True
        thread.join(timeout=10)


def _closed_within(sock: socket.socket, seconds: float) -> bool:
    sock.settimeout(seconds)
    try:
        while sock.recv(4096):
            pass
        return True
    except TimeoutError:
        return False
    except ConnectionError:
        return True


GET = b"GET /healthz HTTP/1.1\r\nHost: t\r\n\r\n"


def _answer(sock: socket.socket) -> bytes:
    sock.settimeout(5)
    data = b""
    while b"\r\n\r\n" not in data or not data.endswith((b"}", b"Unavailable")):
        piece = sock.recv(4096)
        if not piece:
            break
        data += piece
    return data


@pytest.mark.parametrize("opening", [b"", b"GET /healthz HTTP/1.1\r\nHo"])
def test_a_connection_that_never_finishes_its_headers_is_closed(serve, opening):
    connect, _ = serve(header_timeout_seconds=0.5)
    assert _closed_within(connect(opening), 4)


def test_a_second_request_cannot_be_trickled_for_ever(serve):
    connect, _ = serve(header_timeout_seconds=0.5)
    sock = connect(GET)
    assert b"200 OK" in _answer(sock)
    sock.sendall(b"GET /healthz HT")
    assert _closed_within(sock, 4)


def test_keep_alive_still_works(serve):
    connect, _ = serve(header_timeout_seconds=0.5)
    sock = connect(GET)
    assert b"200 OK" in _answer(sock)
    sock.sendall(GET)
    assert b"200 OK" in _answer(sock)


def test_a_slow_body_outlasts_the_header_timeout(serve):
    connect, _ = serve(header_timeout_seconds=0.3)
    body = _login_body()
    head = (
        f"POST {API}/auth/login HTTP/1.1\r\nHost: t\r\nContent-Type: application/json\r\n"
        f"Content-Length: {len(body)}\r\n\r\n"
    ).encode()
    sock = connect(head)
    for i in range(0, len(body), 10):
        time.sleep(0.2)
        sock.sendall(body[i : i + 10])
    sock.settimeout(5)
    assert sock.recv(4096).startswith(b"HTTP/1.1 401")


def test_the_connection_limit_answers_503_and_recovers(serve):
    connect, base = serve(max_connections=4, header_timeout_seconds=1.0)
    idle = [connect() for _ in range(4)]
    assert httpx.get(f"{base}/healthz").status_code == 503
    assert all(_closed_within(sock, 4) for sock in idle)
    assert httpx.get(f"{base}/healthz").status_code == 200


def test_one_address_cannot_take_every_connection(serve, caplog):
    connect, _ = serve(exempt_loopback=False, max_connections_per_address=3)
    held = [connect() for _ in range(3)]
    assert _closed_within(connect(), 2)
    assert _closed_within(connect(), 2)
    warnings = [r for r in caplog.records if r.getMessage() == "connection refused"]
    assert [r.client_ip for r in warnings] == ["127.0.0.1"]  # said once, not once per drop
    held[0].close()
    time.sleep(0.2)
    assert b"200 OK" in _answer(connect(GET))


def test_this_host_calling_by_its_own_name_is_not_capped(app):
    """The server MSI's web apps reach the controller at the host's LAN address when the
    certificate does not name localhost, so peer and local address are the same, not loopback."""
    protocol = connection_options(app.state.settings)["http"]
    assert protocol.exempt_peer(("10.1.2.3", 50000), ("10.1.2.3", 8443))
    assert not protocol.exempt_peer(("10.1.2.4", 50000), ("10.1.2.3", 8443))
    assert protocol.exempt_peer(("::ffff:127.0.0.1", 50000), ("10.1.2.3", 8443))


def test_the_web_apps_on_the_same_host_are_not_capped_per_address(serve):
    connect, _ = serve(max_connections_per_address=1)
    connect()
    assert b"200 OK" in _answer(connect(GET))


def test_the_header_timeout_works_over_tls(serve):
    connect, base = serve(tls=True, header_timeout_seconds=0.5)
    with httpx.Client(verify=serve.tls) as http:
        assert http.get(f"{base}/healthz").status_code == 200
    assert _closed_within(connect(), 4)


def test_a_tls_handshake_that_never_happens_is_cut_off(serve):
    """Before the handshake ends no protocol of ours exists; asyncio's own limit is 60 s."""
    connect, _ = serve(tls=True, header_timeout_seconds=0.5)
    assert _closed_within(connect(handshake=False), 4)


def test_hanging_up_before_the_answer_does_not_keep_the_slot(serve):
    """An unread body pauses reading, and asyncio's TLS layer cannot finish closing a
    transport whose reading is paused: without help the connection is counted for ever."""
    connect, _ = serve(tls=True, exempt_loopback=False)
    size = 70_000  # over uvicorn's read high-water mark
    request = (
        f"GET /healthz HTTP/1.1\r\nHost: t\r\nConnection: close\r\nContent-Length: {size}\r\n\r\n"
    ).encode() + b"x" * size
    for _ in range(5):
        sock = connect(request)
        # Half-close the TCP stream under the TLS layer, without a close notice.
        socket.socket.shutdown(sock, socket.SHUT_WR)
        sock.settimeout(0.3)
        try:
            while sock.recv(4096):
                pass
        except OSError:
            pass
        sock.close()
    deadline = time.monotonic() + 5
    state = serve.server.server_state
    while state.connections or serve.protocol.open_by_address:
        assert time.monotonic() < deadline, (len(state.connections), serve.protocol.open_by_address)
        time.sleep(0.05)


def _upload_head(size: int, extra: str = "") -> bytes:
    return (
        f"POST {API}/packages HTTP/1.1\r\nHost: t\r\nContent-Type: application/json\r\n"
        f"Authorization: Bearer udcs_s_nonsense\r\nContent-Length: {size}\r\n{extra}\r\n"
    ).encode()


@pytest.mark.parametrize("extra", ["", "Expect: 100-continue\r\n"])
def test_a_refusal_is_sent_before_any_of_the_body(serve, extra):
    connect, _ = serve()
    assert _answer(connect(_upload_head(3 * MIB, extra))).startswith(b"HTTP/1.1 401")


@pytest.mark.parametrize("tls", [False, True], ids=["http", "tls"])
def test_a_client_that_sends_its_whole_body_still_receives_the_refusal(serve, tls):
    """An agent or browser with a dead credential must see the 401, not a reset."""
    connect, _ = serve(tls=tls)
    sock = connect(_upload_head(3 * MIB))
    sock.sendall(b" " * (3 * MIB))
    assert _answer(sock).startswith(b"HTTP/1.1 401")
    sock.sendall(GET)
    assert b"200 OK" in _answer(sock)


def test_a_refused_sender_that_stalls_is_disconnected(serve):
    connect, _ = serve(header_timeout_seconds=0.5)
    sock = connect(_upload_head(3 * MIB) + b" " * KIB)
    assert _closed_within(sock, 4)


# -- found by the review of the value limit -----------------------------------------------------


@pytest.mark.parametrize("field", ["name", "dataset"])
def test_an_over_long_name_is_not_echoed_back(client, student_headers, field):
    """One value, so within every count; the error message used to repeat all of it."""
    long_name = "\U0001f600" + "\x7f" * MIB
    manifest = _environment(1, {})
    if field == "name":
        manifest["name"] = long_name
    else:
        manifest["inputs"] = [{"name": long_name, "digest": "a" * 64}]
    response = client.post(
        f"{API}/packages",
        content=json.dumps(manifest, ensure_ascii=False).encode(),
        headers={**JSON, **student_headers},
    )
    assert response.status_code == 422
    assert len(response.content) < 2 * KIB, len(response.content)


@pytest.mark.parametrize("values", [70_000, 125_000])
def test_a_small_manifest_may_hold_as_many_values_as_a_large_one(
    app, client, student_headers, values
):
    """With a raised config limit, a body under the default size was held to the default
    number of values although a larger one was not."""
    _set(app, package_policy_json=json.dumps({"max_config_bytes": MIB}))
    body = _compact(
        _environment(1, {"mask": [0] * values}) | {"lock": [{"name": "p", "version": "1"}]}
    )
    assert len(body) <= DEFAULT_BODY_LIMIT
    response = client.post(f"{API}/packages", content=body, headers={**JSON, **student_headers})
    assert response.status_code != 413, response.text


def test_a_small_body_of_many_values_is_still_checked_for_a_credential_first(client):
    body = _compact({"config": [0] * 70_000})
    assert len(body) <= DEFAULT_BODY_LIMIT
    response = client.post(f"{API}/packages", content=body, headers=JSON)
    assert response.status_code == 401


@pytest.mark.parametrize("config", [b'{"a":"\\ud800"}', b'{"\\ud800":1}', b'{"a":["\\udfff"]}'])
def test_a_lone_surrogate_in_config_is_422_not_500(client, student_headers, config):
    body = _compact(_environment(1, {})).replace(b'"config":{}', b'"config":' + config)
    assert config in body
    response = client.post(f"{API}/packages", content=body, headers={**JSON, **student_headers})
    assert response.status_code == 422, response.text
