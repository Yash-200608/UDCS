"""How much memory can clients make the controller hold by never finishing a request?

Starts a throwaway controller (SQLite, loopback, plain HTTP) as a separate process, opens many
connections that each send all but the last byte of a request body, and reports the server's
memory, what each connection was answered, and whether an ordinary request still works.

    uv run python tools/experiments/request_memory.py [--clients 32] [--hold 45]

Scenarios: unauthenticated login; unauthenticated job submission; signed-in chunk upload;
connections that send nothing at all. Loopback and SQLite only: it measures this code path,
not a LAN or PostgreSQL.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import secrets
import socket
import subprocess
import sys
import tempfile
import threading
import time
from collections import Counter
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


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--clients", type=int, default=32)
    parser.add_argument("--hold", type=float, default=45, help="seconds before the last reading")
    parser.add_argument("--idle", type=int, default=600, help="connections that send nothing")
    parser.add_argument("--only", choices=["login", "jobs", "chunk", "idle"])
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
        for only in [args.only] if args.only else ["login", "jobs", "chunk", "idle"]:
            # A fresh server each time, so one scenario's freed memory does not hide the next.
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
                run_one(only, server, base, port, password, args)
            finally:
                for process in psutil.Process(server.pid).children(recursive=True):
                    process.kill()
                server.kill()
                server.wait(timeout=10)
                log.close()
    return 0


def run_one(only: str, server, base: str, port: int, password: str, args) -> None:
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
        token = httpx.post(
            f"{base}{API}/auth/login", json={"username": "measure", "password": password}
        ).json()["access_token"]
        auth = {"Authorization": f"Bearer {token}"}
        start = httpx.post(
            f"{base}{API}/blobs/uploads",
            headers=auth,
            json={"sha256": "0" * 64, "size": size},
        ).json()
        head = _head(
            "PUT",
            f"{API}/blobs/uploads/{start['upload_id']}?offset=0",
            size,
            {**auth, CHUNK_SHA256_HEADER: hashlib.sha256(b"").hexdigest()},
        )
        clients = [Client(port, head, size) for _ in range(n)]
        scenario("signed-in chunk upload, 8 MiB declared", server, base, clients, args.hold)
    else:
        clients = [Client(port, b"", 0) for _ in range(args.idle)]
        scenario("connections that send nothing", server, base, clients, args.hold)


if __name__ == "__main__":
    sys.exit(main())
