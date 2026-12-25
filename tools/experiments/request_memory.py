"""How much memory can clients make the controller hold by never finishing a request?

Starts a throwaway controller (SQLite, loopback, plain HTTP) as a separate process, opens many
connections that each send all but the last byte of a request body, and reports the server's
memory, what each connection was answered, and whether an ordinary request still works.

    uv run python tools/experiments/request_memory.py [--clients 32] [--hold 45]

Scenarios: unauthenticated login; unauthenticated job submission; signed-in chunk upload;
connections that send nothing at all; and, for the routes that take large bodies:

- routes: what each one answers a client that sends headers only and no credential
  ("no answer" means the controller is waiting to read the body);
- budget: unauthenticated clients hold large bodies while a signed-in client uploads a chunk;
- parse: one 16 MiB JSON body of empty arrays, without a credential and with one;
- accepted-*: the costliest 16 MiB bodies the bound on JSON values still lets through, the
  largest legitimate ones, and the costliest a caller without a credential can have parsed.
  The signed-in user here is an administrator, so the audit route is measured too.

Loopback and SQLite only: it measures this code path, not a LAN or PostgreSQL.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import secrets
import socket
import subprocess
import sys
import tempfile
import threading
import time
from collections import Counter
from contextlib import contextmanager
from pathlib import Path

import httpx
import psutil

from udcs_shared.packages import CHUNK_SHA256_HEADER

MIB = 2**20
API = "/api/v1"


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _memory(pid: int) -> int:
    """Private bytes of the server process and its children (the venv launcher on Windows)."""
    root = psutil.Process(pid)
    total = 0
    for process in [root, *root.children(recursive=True)]:
        info = process.memory_info()
        total += getattr(info, "private", info.rss)
    return total


class Client:
    """One connection that sends a request and then stalls one byte short."""

    def __init__(self, port: int, head: bytes, body_size: int) -> None:
        self.port, self.head, self.body_size = port, head, body_size
        self.sock: socket.socket | None = None
        self.status = "no answer"
        self.sent = 0

    def run(self) -> None:
        try:
            self.sock = socket.create_connection(("127.0.0.1", self.port), timeout=30)
            self.sock.sendall(self.head)
            block = b" " * (256 * 1024)
            left = max(self.body_size - 1, 0)
            while left:
                part = block[: min(left, len(block))]
                self.sock.sendall(part)
                left -= len(part)
                self.sent += len(part)
        except OSError:
            pass  # the server answered early and closed; the answer is read below

    def poll(self) -> None:
        if self.sock is None or self.status != "no answer":
            return
        try:
            self.sock.settimeout(0.05)
            data = self.sock.recv(4096)
            self.status = data.split(b"\r\n")[0].decode()[9:] if data else "closed"
        except TimeoutError:
            pass
        except OSError:
            self.status = "reset"

    def close(self) -> None:
        if self.sock is not None:
            self.sock.close()


def _head(method: str, path: str, length: int, headers: dict[str, str] | None = None) -> bytes:
    lines = [f"{method} {path} HTTP/1.1", "Host: 127.0.0.1"]
    if length:
        lines += ["Content-Type: application/json", f"Content-Length: {length}"]
    lines += [f"{k}: {v}" for k, v in (headers or {}).items()]
    return ("\r\n".join(lines) + "\r\n\r\n").encode() if length else b""


def _ordinary_request(base: str) -> str:
    started = time.perf_counter()
    try:
        response = httpx.get(f"{base}/healthz", timeout=8)
    except httpx.HTTPError as exc:
        return f"no answer ({type(exc).__name__})"
    return f"HTTP {response.status_code} in {time.perf_counter() - started:.2f} s"


def _sign_in(base: str, password: str) -> dict[str, str]:
    token = httpx.post(
        f"{base}{API}/auth/login", json={"username": "measure", "password": password}
    ).json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


def _start_upload(base: str, auth: dict[str, str], size: int) -> str:
    started = httpx.post(
        f"{base}{API}/blobs/uploads", headers=auth, json={"sha256": "0" * 64, "size": size}
    ).json()
    return f"{API}/blobs/uploads/{started['upload_id']}?offset=0"


def _peak_memory(pid: int) -> int:
    """The highest private bytes each process has had (Windows only, 0 elsewhere)."""
    root = psutil.Process(pid)
    return sum(
        getattr(process.memory_info(), "peak_pagefile", 0)
        for process in [root, *root.children(recursive=True)]
    )


def routes(port: int) -> None:
    node = "00000000-0000-0000-0000-000000000000"
    large = [
        ("POST", "/packages"),
        ("PUT", f"/agent/jobs/{node}/outputs"),
        ("POST", f"/admin/nodes/{node}/exposure-audits"),
        ("POST", "/agent/jobs/sync"),
        ("PUT", f"/agent/jobs/{node}/checkpoint"),
        ("PUT", f"/blobs/uploads/{node}?offset=0"),
        ("PUT", f"/agent/blobs/uploads/{node}?offset=0"),
    ]
    print("\nheaders only (3 MiB declared, nothing sent), no credential")
    for method, path in large:
        with socket.create_connection(("127.0.0.1", port), timeout=3) as sock:
            sock.sendall(_head(method, f"{API}{path}", 3 * MIB))
            try:
                answer = sock.recv(4096).split(b"\r\n")[0].decode()[9:]
            except TimeoutError:
                answer = "no answer in 3 s (waiting for the body)"
        print(f"  {method:5}{path.replace(node, '{id}'):45}{answer}")


def budget(server, base: str, port: int, password: str, n: int) -> None:
    size = 16 * MIB
    auth = _sign_in(base, password)
    target = _start_upload(base, auth, 8 * MIB)
    head = _head("POST", f"{API}/packages", size)
    clients = [Client(port, head, size) for _ in range(n)]
    before = _memory(server.pid)
    threads = [threading.Thread(target=c.run, daemon=True) for c in clients]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=60)
    time.sleep(2)
    for client in clients:
        client.poll()
    held = _memory(server.pid)
    chunk = bytes(8 * MIB)
    headers = {**auth, CHUNK_SHA256_HEADER: hashlib.sha256(chunk).hexdigest()}
    try:
        real = httpx.put(f"{base}{target}", headers=headers, content=chunk, timeout=30)
        real_answer = f"HTTP {real.status_code}"
    except httpx.HTTPError as exc:
        real_answer = f"no answer ({type(exc).__name__})"
    print(f"\nbudget: {n} unauthenticated POST /packages, 16 MiB each, all but the last byte")
    print(f"  server memory            {before / MIB:8.0f} MiB  (+{(held - before) / MIB:.0f})")
    print(f"  answers to them          {dict(Counter(c.status for c in clients))}")
    print(f"  signed-in 8 MiB chunk    {real_answer}")
    for client in clients:
        client.close()


def parse(
    server, base: str, auth: dict[str, str], title: str, body: bytes, path: str, times: int = 1
) -> None:
    stop = threading.Event()
    waits: list[float] = []

    def probe() -> None:
        with httpx.Client(timeout=30) as client:
            while not stop.is_set():
                started = time.perf_counter()
                client.get(f"{base}/healthz")
                waits.append(time.perf_counter() - started)
                time.sleep(0.02)

    answers: list[str] = []
    headers = {"Content-Type": "application/json", **auth}

    def send() -> None:
        try:
            response = httpx.post(f"{base}{API}{path}", headers=headers, content=body, timeout=120)
            answers.append(f"HTTP {response.status_code}")
        except httpx.HTTPError as exc:
            answers.append(f"no answer ({type(exc).__name__})")

    before = _memory(server.pid)
    prober = threading.Thread(target=probe, daemon=True)
    prober.start()
    started = time.perf_counter()
    senders = [threading.Thread(target=send) for _ in range(times)]
    for sender in senders:
        sender.start()
    for sender in senders:
        sender.join()
    taken = time.perf_counter() - started
    time.sleep(0.2)
    stop.set()
    prober.join(timeout=30)
    peak = _peak_memory(server.pid)
    rise = f"+{(peak - before) / MIB:.0f} MiB" if peak else "not measured on this platform"
    print(f"\nparse: {times} x {len(body) / MIB:.1f} MiB of {title} to POST {path}")
    print(f"  answers                  {dict(Counter(answers))} after {taken:.2f} s")
    print(f"  server memory peak       {rise}")
    print(f"  slowest GET /healthz     {max(waits, default=0):.2f} s")


def _empty_arrays() -> bytes:
    count = (16 * MIB - 10) // 3
    return b'{"a":[' + b"[]," * (count - 1) + b"[]]}"


def _padded(members: str) -> bytes:
    """An object of `members` and a 16 MiB string, one character of it outside the Basic
    Multilingual Plane, which makes the decoded text take 4 bytes a character."""
    body = f'{{{members},"p":"\U0001f600'.encode()
    return body + b"x" * (16 * MIB - len(body) - 2) + b'"}'


def _largest_manifest() -> bytes:
    """An environment of 50,000 files and 5,000 lock entries (none of its blobs uploaded)."""
    files = [
        {"path": f"Lib/site-packages/p{i:06d}.py", "sha256": "a" * 64, "size": 1}
        for i in range(50_000)
    ]
    lock = [{"name": f"p{i}", "version": "1.0"} for i in range(5000)]
    manifest = {"schema_version": 1, "kind": "environment", "name": "torch", "version": "1"}
    manifest |= {"platform": "win_amd64", "files": files, "lock": lock}
    return json.dumps(manifest, separators=(",", ":")).encode()


def _largest_audit() -> bytes:
    finding = {"category": "pipe", "target": "{,}", "access": "list"}
    finding |= {"sensitive": False, "detail": ""}
    report = {"generated_at": "2026-01-05T09:00:00Z", "hostname": "h", "os_release": "11"}
    report |= {"os_version": "10", "build": 1, "agent_version": "1", "runner": "SYSTEM"}
    report |= {"appcontainer": True, "integrity_rid": 4096, "findings": [finding] * 200_000}
    return json.dumps(report, separators=(",", ":")).encode()


# The default limits of the manifest and audit routes, less room for the members around.
MANIFEST_VALUES, AUDIT_VALUES = 250_000, 1_200_000
ACCEPTED = {
    "accepted-dicts": (
        "small objects",
        "/packages",
        lambda: _padded('"files":[' + ",".join(['{"":0}'] * (MANIFEST_VALUES // 2)) + "]"),
        1,
    ),
    "accepted-errors": (
        "wrong values, one validation error each",
        "/packages",
        lambda: _padded('"files":[' + ",".join(["0"] * MANIFEST_VALUES) + "]"),
        1,
    ),
    "accepted-x16": (
        "small objects, at once",
        "/packages",
        lambda: _padded('"files":[' + ",".join(['{"":0}'] * (MANIFEST_VALUES // 2)) + "]"),
        16,
    ),
    "accepted-audit": (
        "small objects",
        f"/admin/nodes/{'0' * 8}-0000-0000-0000-{'0' * 12}/exposure-audits",
        lambda: _padded('"findings":[' + ",".join(['{"":0}'] * (AUDIT_VALUES // 2)) + "]"),
        1,
    ),
    "accepted-audit-errors": (
        "wrong values, one validation error each",
        f"/admin/nodes/{'0' * 8}-0000-0000-0000-{'0' * 12}/exposure-audits",
        lambda: _padded('"truncated":[' + ",".join(["0"] * AUDIT_VALUES) + "]"),
        1,
    ),
    "accepted-manifest": ("the largest environment manifest", "/packages", _largest_manifest, 1),
    "accepted-audit-valid": (
        "the largest exposure audit",
        f"/admin/nodes/{'0' * 8}-0000-0000-0000-{'0' * 12}/exposure-audits",
        _largest_audit,
        1,
    ),
}


def _unknown_members() -> bytes:
    """As many as fit in the 256 KiB every route takes."""
    return ("{" + ",".join(f'"{i}":0' for i in range(26_000)) + "}").encode()


ACCEPTED["accepted-jobs"] = ("unknown members, at once", "/jobs", _unknown_members, 16)
# The same, sent without a credential.
ANONYMOUS = "accepted-anonymous"


def scenario(name: str, server, base: str, clients: list[Client], hold: float) -> None:
    before = _memory(server.pid)
    threads = [threading.Thread(target=c.run, daemon=True) for c in clients]
    started = time.monotonic()
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=60)
    time.sleep(2)
    peak = _memory(server.pid)
    during = _ordinary_request(base)
    time.sleep(max(0.0, hold - (time.monotonic() - started)))
    for client in clients:
        client.poll()
    held = _memory(server.pid)
    print(f"\n{name}: {len(clients)} connections")
    print(f"  body bytes sent          {sum(c.sent for c in clients) / MIB:8.0f} MiB")
    print(f"  server memory before     {before / MIB:8.0f} MiB")
    print(f"  after sending            {peak / MIB:8.0f} MiB  (+{(peak - before) / MIB:.0f})")
    print(
        f"  after {hold:3.0f} s               {held / MIB:8.0f} MiB  (+{(held - before) / MIB:.0f})"
    )
    print(f"  answers                  {dict(Counter(c.status for c in clients))}")
    print(f"  GET /healthz meanwhile   {during}")
    for client in clients:
        client.close()
    time.sleep(2)


SCENARIOS = ["login", "jobs", "chunk", "idle", "routes", "budget", "parse", "parse-signed-in"]
SCENARIOS += [*ACCEPTED, ANONYMOUS]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--clients", type=int, default=32)
    parser.add_argument("--hold", type=float, default=45, help="seconds before the last reading")
    parser.add_argument("--idle", type=int, default=600, help="connections that send nothing")
    parser.add_argument("--only", choices=SCENARIOS)
    args = parser.parse_args()

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        password = secrets.token_urlsafe(24)
        env = {k: v for k, v in os.environ.items() if not k.startswith("UDCS_")}
        env |= {
            "UDCS_DATABASE_URL": f"sqlite:///{(Path(tmp) / 'c.db').as_posix()}",
            "UDCS_BLOB_DIR": str(Path(tmp) / "blobs"),
            "UDCS_LOG_LEVEL": "WARNING",
            "UDCS_BOOTSTRAP_ADMIN_PASSWORD": password,
        }
        cli = [sys.executable, "-m", "udcs_controller.cli"]
        quiet = {"env": env, "check": True, "capture_output": True}
        subprocess.run([*cli, "migrate"], **quiet)
        subprocess.run([*cli, "create-admin", "--username", "measure"], **quiet)
        port = _free_port()
        base = f"http://127.0.0.1:{port}"

        @contextmanager
        def serving():
            log = open(Path(tmp) / "server.log", "ab")
            server = subprocess.Popen(
                [*cli, "serve", "--port", str(port)], env=env, stdout=log, stderr=log
            )
            try:
                for _ in range(100):
                    if _ordinary_request(base).startswith("HTTP 200"):
                        break
                    time.sleep(0.1)
                else:
                    sys.exit("the controller did not start")
                yield server
            finally:
                for process in psutil.Process(server.pid).children(recursive=True):
                    process.kill()
                server.kill()
                server.wait(timeout=10)
                log.close()

        for only in [args.only] if args.only else SCENARIOS:
            auth: dict[str, str] = {}
            if only == "parse-signed-in" or only in ACCEPTED:
                # Signed in on a server of its own: hashing the password takes 64 MiB, which
                # would be the measured server's peak whatever the request then costs. The
                # session is in the database, so the next server knows it.
                with serving():
                    auth = _sign_in(base, password)
            # A fresh server each time, so one scenario's freed memory does not hide the next.
            with serving() as server:
                run_one(only, server, base, port, password, auth, args)
    return 0


def run_one(
    only: str, server, base: str, port: int, password: str, auth: dict[str, str], args
) -> None:
    n = args.clients
    if only == "login":
        size = 16 * MIB
        head = _head("POST", f"{API}/auth/login", size)
        clients = [Client(port, head, size) for _ in range(n)]
        scenario("unauthenticated login, 16 MiB declared", server, base, clients, args.hold)
    elif only == "jobs":
        size = 16 * MIB
        head = _head("POST", f"{API}/jobs", size)
        clients = [Client(port, head, size) for _ in range(n)]
        scenario(
            "unauthenticated job submission, 16 MiB declared", server, base, clients, args.hold
        )
    elif only == "chunk":
        size = 8 * MIB
        auth = _sign_in(base, password)
        head = _head(
            "PUT",
            _start_upload(base, auth, size),
            size,
            {**auth, CHUNK_SHA256_HEADER: hashlib.sha256(b"").hexdigest()},
        )
        clients = [Client(port, head, size) for _ in range(n)]
        scenario("signed-in chunk upload, 8 MiB declared", server, base, clients, args.hold)
    elif only == "routes":
        routes(port)
    elif only == "budget":
        budget(server, base, port, password, n)
    elif only == "parse":
        parse(server, base, {}, "empty arrays, no credential", _empty_arrays(), "/packages")
    elif only == "parse-signed-in":
        parse(server, base, auth, "empty arrays, signed in", _empty_arrays(), "/packages")
    elif only == ANONYMOUS:
        title = "unknown members, no credential"
        parse(server, base, {}, title, _unknown_members(), "/agent/enroll", 16)
    elif only in ACCEPTED:
        title, path, body, times = ACCEPTED[only]
        parse(server, base, auth, title, body(), path, times)
    else:
        clients = [Client(port, b"", 0) for _ in range(args.idle)]
        scenario("connections that send nothing", server, base, clients, args.hold)


if __name__ == "__main__":
    sys.exit(main())
