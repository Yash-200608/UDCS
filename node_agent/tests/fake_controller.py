"""A local fake controller and an enrolled AgentApp runner, shared by the NVML tests.

The fake speaks the agent API over plain HTTP on 127.0.0.1 (the real ControllerClient
talks to it): it accepts inventory, answers heartbeats and returns empty job syncs, and
records what it received. Not a test module (no `test_` prefix).
"""

from __future__ import annotations

import json
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HEARTBEAT = {
    "heartbeat_interval_seconds": 5,
    "inventory_required": False,
    "admin_state": "active",
    "protection_policy": None,
    "rotate_credential": False,
}
JOB_SYNC = {"assignments": [], "cancel": [], "acknowledged": [], "lease_seconds": 60}


class FakeController:
    """Minimal agent API: inventory, heartbeat, job sync. Records what it receives."""

    def __init__(self) -> None:
        self.inventories: list[int] = []  # GPU count of each inventory upload
        self.inventory_errors: list[str | None] = []
        self.heartbeats: list[int] = []  # NVML GPU entries in each heartbeat's telemetry
        self.usage_gpus: list[int | None] = []  # PDH usage.gpus entries (None: no usage)
        self.syncs = 0
        self.sync_kinds: list[list[str]] = []  # workload classes offered in each job sync
        self.unknown: list[str] = []
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args):  # keep test output clean
                pass

            def _body(self):
                length = int(self.headers.get("Content-Length") or 0)
                return json.loads(self.rfile.read(length) or b"{}")

            def _reply(self, status: int, payload: dict | None = None) -> None:
                data = json.dumps(payload).encode() if payload is not None else b""
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_PUT(self):
                if self.path == "/api/v1/agent/inventory":
                    inventory = self._body()["inventory"]
                    fake.inventories.append(len(inventory["gpus"]))
                    fake.inventory_errors.append(inventory.get("gpu_discovery_error"))
                    return self._reply(204)
                fake.unknown.append(f"PUT {self.path}")
                return self._reply(404, {"detail": "not found"})

            def do_POST(self):
                if self.path == "/api/v1/agent/heartbeat":
                    telemetry = self._body()["telemetry"]
                    usage = telemetry.get("usage")
                    fake.usage_gpus.append(len(usage["gpus"]) if usage else None)
                    fake.heartbeats.append(len(telemetry["gpus"]))
                    return self._reply(200, HEARTBEAT)
                if self.path == "/api/v1/agent/jobs/sync":
                    capacity = self._body().get("capacity") or {}
                    fake.sync_kinds.append(list(capacity.get("kinds", [])))
                    fake.syncs += 1
                    return self._reply(200, JOB_SYNC)
                fake.unknown.append(f"POST {self.path}")
                return self._reply(404, {"detail": "not found"})

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self) -> FakeController:
        self.thread.start()
        return self

    def __exit__(self, *_exc) -> None:
        self.server.shutdown()
        self.server.server_close()


def wait_for(predicate, timeout: float = 30.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.05)
    return False


def enroll(data_dir: Path, controller_url: str) -> None:
    from udcs_agent.config import CREDENTIAL_FILENAME, AgentConfig, save_config
    from udcs_agent.credentials import CredentialStore, NodeCredential

    save_config(data_dir, AgentConfig(controller_url=controller_url, allow_insecure_http=True))
    CredentialStore(data_dir / CREDENTIAL_FILENAME).save(
        NodeCredential(node_id=uuid.uuid4(), secret="udcs_n_" + "x" * 43)
    )


class EnrolledAgent:
    """The real AgentApp, enrolled against `controller`, on a thread."""

    def __init__(self, data_dir: Path, controller: FakeController) -> None:
        from udcs_agent.app import AgentApp

        enroll(data_dir, controller.url)
        self.stop = threading.Event()
        self.app = AgentApp(
            data_dir, stop=self.stop, require_secure_data_dir=False, helper_channel=False
        )
        self.result: dict[str, int] = {}
        self.thread = threading.Thread(target=lambda: self.result.update(code=self.app.run()))

    def __enter__(self) -> EnrolledAgent:
        self.thread.start()
        return self

    def __exit__(self, *_exc) -> None:
        self.stop.set()
        self.thread.join(timeout=20)
        assert not self.thread.is_alive(), "agent did not stop"
