"""Shared e2e fixtures: a real controller over TLS (throwaway CA), on a free port."""

from __future__ import annotations

import asyncio
import contextlib
import os
import socket
import sys
import threading
import time
import traceback
import warnings
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest
import trustme
import uvicorn

from udcs_controller.auth.permissions import Role
from udcs_controller.auth.service import create_user
from udcs_controller.config import Settings
from udcs_controller.core.connections import connection_options
from udcs_controller.database.base import utcnow
from udcs_controller.database.migrate import upgrade_to_head
from udcs_controller.main import create_app
from udcs_controller.nodes.service import create_enrollment_key

ADMIN_PASSWORD = "e2e-admin-password"
# A request still unanswered after this long is reported. It has to be well under the
# client timeout, so that the report is taken while the request is stuck.
SLOW_REQUEST_SECONDS = 3.0
# What the tests' own clients wait. CI Windows runners have answered after 7 to 8 s,
# which httpx's 5 s default turns into a failure; a real hang still fails.
REQUEST_TIMEOUT_SECONDS = 30.0
# Innermost frames shown for each thread; the outer ones are pytest's and asyncio's own.
REPORTED_FRAMES = 12


def _await_chain(coro) -> str:
    """What a task is waiting on. `Task.get_stack` stops at the outermost coroutine."""
    steps = []
    while coro is not None:
        frame = getattr(coro, "cr_frame", None) or getattr(coro, "gi_frame", None)
        if frame is None:
            steps.append(type(coro).__name__)
            break
        steps.append(f"{frame.f_code.co_name}:{frame.f_lineno}")
        coro = getattr(coro, "cr_await", None) or getattr(coro, "gi_yieldfrom", None)
    return " -> ".join(steps)


def _server_state(server: uvicorn.Server) -> list[str]:
    """What the server's event loop is serving. Runs on that loop."""
    lines = []
    for connection in list(server.server_state.connections):
        conn = getattr(connection, "conn", None)
        transport = getattr(connection, "transport", None)
        lines.append(
            f"  {type(connection).__name__} client={getattr(connection, 'client', None)}"
            f" our_state={getattr(conn, 'our_state', None)}"
            f" their_state={getattr(conn, 'their_state', None)}"
            f" reading={transport and transport.is_reading()}"
            f" closing={transport and transport.is_closing()}"
        )
    lines.insert(0, f"connections past the TLS handshake: {len(lines)}")
    for task in asyncio.all_tasks():
        lines.append(f"task {task.get_name()}: {_await_chain(task.get_coro())}")
    return lines


def _stall_report(server: uvicorn.Server, what: str, started: float, after: float) -> str:
    """Where every thread and the server loop are while a request is unanswered."""
    waited = time.monotonic() - started
    # A report that starts much later than asked means the whole process was not
    # being scheduled, which points at the machine rather than at the server.
    lines = [f"--- slow request: {what}, unanswered after {waited:.1f}s (asked at {after:.1f}s)"]
    names = {thread.ident: thread.name for thread in threading.enumerate()}
    for ident, frame in sys._current_frames().items():
        if ident != threading.get_ident():
            lines.append(f"thread {names.get(ident, ident)}:")
            lines.extend(
                "  " + entry.rstrip()
                for entry in traceback.format_stack(frame, limit=REPORTED_FRAMES)
            )

    answered = threading.Event()
    state: list[str] = []

    def collect() -> None:
        try:
            state.extend(_server_state(server))
        finally:
            answered.set()

    asked = time.monotonic()
    try:
        server.servers[0].get_loop().call_soon_threadsafe(collect)
    except (IndexError, RuntimeError) as exc:
        lines.append(f"no server event loop to ask: {exc!r}")
    else:
        if answered.wait(1.0):
            lines.append(f"event loop answered in {time.monotonic() - asked:.3f}s")
            lines.extend(state)
        else:
            lines.append("event loop did not answer within 1s: something is blocking it")
    return "\n".join(lines) + "\n--- end of slow request report\n"


@contextlib.contextmanager
def _reporting_slow_requests(server: uvicorn.Server, port: int, after: float):
    """Report any httpx request to this server that is slow or times out.

    The server runs with its access log off, so a client timeout alone says nothing
    about where the request was. Only failed tests show the report on screen; a
    request that was slow and still succeeded is also named in the warnings summary.
    With UDCS_E2E_REPORT_DIR set, every report is kept there as a file, which CI
    uploads whether or not the tests pass.
    """
    send = httpx.Client.send

    def watched_send(client, request, *args, **kwargs):
        if request.url.port != port:
            return send(client, request, *args, **kwargs)
        what = f"{request.method} {request.url.path}"
        started = time.monotonic()
        reported = threading.Event()
        folder = os.environ.get("UDCS_E2E_REPORT_DIR")
        kept = Path(folder) / f"slow-{os.getpid()}-{time.monotonic_ns()}.txt" if folder else None

        def keep(text: str) -> None:
            if kept is not None:
                kept.parent.mkdir(parents=True, exist_ok=True)
                with kept.open("a", encoding="utf-8") as file:
                    file.write(text)

        def report() -> None:
            reported.set()
            text = _stall_report(server, what, started, after)
            sys.stderr.write(text)
            keep(f"test: {os.environ.get('PYTEST_CURRENT_TEST')}\n{text}")

        def ended(how: str) -> None:
            if reported.is_set():
                keep(f"{what} ended after {time.monotonic() - started:.1f}s: {how}\n")

        timer = threading.Timer(after, report)
        timer.daemon = True
        timer.start()
        try:
            response = send(client, request, *args, **kwargs)
        except httpx.TimeoutException as exc:
            timer.cancel()
            if timer.is_alive():
                timer.join()
            if not reported.is_set():
                report()
            ended(type(exc).__name__)
            raise
        finally:
            timer.cancel()
            if timer.is_alive():
                timer.join()
        ended(f"status {response.status_code}")
        took = time.monotonic() - started
        if took >= after:
            warnings.warn(f"slow request: {what} took {took:.1f}s", stacklevel=2)
        return response

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(httpx.Client, "send", watched_send)
        yield


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@pytest.fixture
def controller(tmp_path):
    with _running_controller(tmp_path) as running:
        yield running


@pytest.fixture
def controller_factory(tmp_path):
    """Start a controller with custom settings, e.g. short heartbeats and leases."""
    stack = contextlib.ExitStack()

    def _start(*, tokens: int = 2, **settings):
        return stack.enter_context(_running_controller(tmp_path, tokens=tokens, **settings))

    with stack:
        yield _start


@contextlib.contextmanager
def _running_controller(
    tmp_path, *, tokens: int = 2, slow_after: float = SLOW_REQUEST_SECONDS, **overrides
):
    overrides.setdefault("blob_dir", str(tmp_path / "blobs"))  # never the repository's var/
    ca = trustme.CA()
    server_cert = ca.issue_cert("127.0.0.1", "localhost")
    cert_file, key_file, ca_file = (tmp_path / n for n in ("server.pem", "server.key", "ca.pem"))
    server_cert.cert_chain_pems[0].write_to_path(str(cert_file))
    server_cert.private_key_pem.write_to_path(str(key_file))
    ca.cert_pem.write_to_path(str(ca_file))

    settings = Settings(
        database_url=f"sqlite:///{(tmp_path / 'e2e.db').as_posix()}",
        log_json=False,
        **overrides,
    )
    app = create_app(settings)
    upgrade_to_head(app.state.engine)
    with app.state.sessionmaker() as db:
        admin = create_user(
            db, username="itadmin", display_name="IT", password=ADMIN_PASSWORD, role=Role.ADMIN
        )
        tokens = [
            create_enrollment_key(
                db,
                created_by=admin,
                lab="E2E Lab",
                ttl=timedelta(minutes=10),
                max_uses=1,
                auto_approve=True,
                note="e2e",
                now=utcnow(),
            )[1]
            for _ in range(tokens)
        ]
        db.commit()

    port = _free_port()
    server = uvicorn.Server(
        uvicorn.Config(
            app,
            host="127.0.0.1",
            port=port,
            ssl_certfile=str(cert_file),
            ssl_keyfile=str(key_file),
            log_config=None,
            access_log=False,
            # What `udcs-controller serve` and the Windows service add.
            **connection_options(settings),
        )
    )
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 15
    while not server.started:
        if time.monotonic() > deadline:
            raise RuntimeError("controller did not start")
        time.sleep(0.05)
    try:
        with _reporting_slow_requests(server, port, slow_after):
            yield SimpleNamespace(
                admin_password=ADMIN_PASSWORD,
                url=f"https://127.0.0.1:{port}",
                ca_file=ca_file,
                request_timeout=REQUEST_TIMEOUT_SECONDS,
                tokens=tokens,
                app=app,
            )
    finally:
        server.should_exit = True
        thread.join(timeout=10)
