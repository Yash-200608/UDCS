"""Simulated lab fleet for developing and screenshotting the web apps. DEVELOPMENT ONLY.

Enrolls fake nodes (every name starts with SIM-) against a LOCAL controller that uses
var/web-dev/udcs.db, heartbeats for them, and runs catalog jobs through the real agent
protocol (enroll, heartbeat, jobs/sync) so every portal state has real data behind it.
Refuses to run against a non-loopback controller or without the dev database.

    uv run python tools/web/dev_fleet.py --controller http://127.0.0.1:8443 --nodes 6 --submit 8

Passwords and tokens are read from var/web-dev/credentials.json / API responses and never printed.
"""
# ruff: noqa: S311  (simulation randomness, not cryptography)

from __future__ import annotations

import argparse
import ipaddress
import json
import random
import sys
import threading
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import ClassVar
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parents[2]
DEV_DB = ROOT / "var" / "web-dev" / "udcs.db"
CREDENTIALS = ROOT / "var" / "web-dev" / "credentials.json"
API = "/api/v1"
BANNER = "SIMULATED FLEET - development only; not real lab machines"
HEARTBEAT_S = 15
SYNC_S = 4
LABS = ("Lab A-101 - simulated", "GPU lab - simulated")  # lab names allow no parentheses


class GuardError(SystemExit):
    pass


def check_guard(controller_url: str, dev_db: Path = DEV_DB) -> None:
    """Refuse unless the controller is on loopback and the dev database exists."""
    host = urlparse(controller_url).hostname or ""
    try:
        loopback = ipaddress.ip_address(host).is_loopback
    except ValueError:
        loopback = host.lower() == "localhost"
    if not loopback:
        raise GuardError(f"refusing: controller host {host!r} is not loopback (dev fleet only)")
    if not dev_db.is_file():
        raise GuardError(f"refusing: dev database {dev_db} not found (run tools/web/dev_seed.py)")


# -- simulated node ----------------------------------------------------------------------------

GPUS = {"RTX 3060": (12, "8.6"), "GTX 1080": (8, "6.1")}


@dataclass
class SimJob:
    job_id: str
    attempt: int
    kind: str
    total: int
    done: float = 0.0
    state: str = "running"
    logs: list[tuple[float, str]] = field(default_factory=list)
    evict_phase: int = 0  # 0 none, 1 evicted (next tick: restart)
    terminal_sent: bool = False

    def log(self, msg: str) -> None:
        self.logs.append((time.monotonic(), msg))


class SimNode(threading.Thread):
    def __init__(
        self, idx: int, base: str, key: str, lab: str, gpu: str | None, stop: threading.Event
    ):
        super().__init__(daemon=True, name=f"sim-{idx}")
        from udcs_shared.hardware import (
            CpuInfo,
            DiskInfo,
            GpuInfo,
            HardwareInventory,
            MemoryInfo,
            OsInfo,
        )

        self.rng = random.Random(idx * 7919)
        self.base, self.key, self.lab, self.gpu, self.stop_ev = base, key, lab, gpu, stop
        prefix = "GPU" if gpu else "A101"
        self.hostname = f"SIM-{prefix}-{idx + 1:02d}"
        self.mem_total = self.rng.choice((16, 32)) * 2**30
        gpus = []
        if gpu:
            gb, cc = GPUS[gpu]
            gpus = [
                GpuInfo(
                    index=0,
                    vendor="nvidia",
                    name=f"NVIDIA GeForce {gpu}",
                    memory_total_bytes=gb * 2**30,
                    compute_capability=cc,
                    driver_version="560.94",
                    cuda_driver_version="12.6",
                )
            ]
        self.inventory = HardwareInventory(
            agent_version="sim-0.1",
            os=OsInfo(system="Windows", release="11", version="10.0.26100", hostname=self.hostname),
            cpu=CpuInfo(
                model="Intel(R) Core(TM) i7-12700 (simulated)",
                architecture="AMD64",
                physical_cores=12,
                logical_cores=20,
                max_frequency_mhz=4900,
            ),
            memory=MemoryInfo(total_bytes=self.mem_total),
            disks=[DiskInfo(mountpoint="C:\\", filesystem="NTFS", total_bytes=512 * 10**9)],
            gpus=gpus,
        )
        self.state = "no_user"
        self.state_until = 0.0
        self.jobs: dict[str, SimJob] = {}
        self.completed = 0
        self.started = time.monotonic()
        self.credential = ""
        self.client = None  # httpx.Client, set in run()
        self.errors = 0

    # simulated student presence -> protection level
    LEVEL: ClassVar[dict[str, str]] = {
        "active": "shared",
        "idle": "away",
        "locked": "away",
        "no_user": "open",
    }

    def _advance_presence(self, now: float) -> None:
        if now >= self.state_until:
            self.state = self.rng.choice(("active", "active", "idle", "locked", "no_user"))
            self.state_until = now + self.rng.uniform(40, 150)

    def _headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.credential}"}

    def _call(self, method: str, path: str, body: dict | None = None) -> dict | None:
        r = self.client.request(
            method, f"{self.base}{API}{path}", json=body, headers=self._headers()
        )
        if r.status_code >= 400:
            self.errors += 1
            print(f"[{self.hostname}] {method} {path} -> HTTP {r.status_code} {r.text[:160]}")
            return None
        return r.json() if r.content else {}

    def enroll(self) -> None:
        from udcs_shared.agent_api import PROTOCOL_VERSION, EnrollRequest

        req = EnrollRequest(
            enrollment_token=self.key,
            protocol_version=PROTOCOL_VERSION,
            inventory=self.inventory,
            requested_name=self.hostname,
        )
        r = self.client.post(f"{self.base}{API}/agent/enroll", json=req.model_dump(mode="json"))
        r.raise_for_status()
        self.credential = r.json()["node_credential"]

    # -- telemetry ----------------------------------------------------------------------------

    def heartbeat(self) -> None:
        from udcs_shared.agent_api import PROTOCOL_VERSION, HeartbeatRequest
        from udcs_shared.protection import (
            GpuUsageSplit,
            InteractiveState,
            ProtectionLevel,
            ProtectionStatus,
            UsageSplit,
        )
        from udcs_shared.telemetry import GpuTelemetry, ResourceUsage, TelemetrySnapshot

        r, active = self.rng, self.state == "active"
        udcs_cpu = sum(
            14.0 if j.state == "throttled" else 45.0
            for j in self.jobs.values()
            if j.state in ("running", "throttled") and j.kind == "cpu"
        )
        other = r.uniform(25, 60) if active else r.uniform(2, 9)
        total = min(100.0, other + udcs_cpu)
        udcs_mem = sum(
            2**28 for j in self.jobs.values() if j.kind == "memory" and j.state != "paused"
        )
        other_mem = int(
            self.mem_total * (r.uniform(0.35, 0.6) if active else r.uniform(0.15, 0.25))
        )
        gpu_jobs = any(j.kind == "gpu" and j.state == "running" for j in self.jobs.values())
        gpu_tel, gpu_split = [], []
        if self.gpu:
            gb = GPUS[self.gpu][0] * 2**30
            util = r.uniform(60, 95) if gpu_jobs else r.uniform(0, 8)
            used = int(gb * (0.5 if gpu_jobs else 0.08))
            gpu_tel = [
                GpuTelemetry(
                    index=0,
                    utilization_percent=util,
                    memory_used_bytes=used,
                    memory_total_bytes=gb,
                    temperature_c=40 + util / 3,
                    power_watts=30 + util * 1.2,
                )
            ]
            gpu_split = [
                GpuUsageSplit(
                    adapter="0x0000AB12",
                    utilization_percent=UsageSplit(
                        total=util, udcs=util if gpu_jobs else 0, non_udcs=0 if gpu_jobs else util
                    ),
                    dedicated_memory_bytes=UsageSplit(
                        total=used, udcs=used if gpu_jobs else 0, non_udcs=0 if gpu_jobs else used
                    ),
                )
            ]
        states = [j.state for j in self.jobs.values()]
        snap = TelemetrySnapshot(
            collected_at=datetime.now(UTC),
            cpu_percent=total,
            memory_total_bytes=self.mem_total,
            memory_available_bytes=self.mem_total - other_mem - udcs_mem,
            disk_free_bytes=300 * 10**9,
            uptime_seconds=3600 + time.monotonic() - self.started,
            interactive_state=InteractiveState(self.state),
            usage=ResourceUsage(
                cpu_percent=UsageSplit(total=total, udcs=udcs_cpu, non_udcs=other),
                memory_bytes=UsageSplit(
                    total=other_mem + udcs_mem, udcs=udcs_mem, non_udcs=other_mem
                ),
                disk_busy_percent=r.uniform(1, 25),
                gpus=gpu_split,
            ),
            protection=ProtectionStatus(
                level=ProtectionLevel(self.LEVEL[self.state]),
                level_since_seconds=r.uniform(5, 120),
                policy_version=1,
                workloads_running=states.count("running"),
                workloads_throttled=states.count("throttled"),
                workloads_paused=states.count("paused"),
            ),
            gpus=gpu_tel,
        )
        req = HeartbeatRequest(
            protocol_version=PROTOCOL_VERSION,
            telemetry=snap,
            inventory_fingerprint=self.inventory.fingerprint(),
        )
        resp = self._call("POST", "/agent/heartbeat", req.model_dump(mode="json"))
        if resp and resp.get("inventory_required"):
            self._call(
                "PUT", "/agent/inventory", {"inventory": self.inventory.model_dump(mode="json")}
            )

    # -- jobs ---------------------------------------------------------------------------------

    def _progress(self, dt: float) -> None:
        active = self.state == "active"
        for j in self.jobs.values():
            if j.evict_phase == 1:  # evicted last tick: restart on the host
                j.evict_phase, j.state = 0, "running"
                j.log("started (host)")
            if j.state == "completed":
                continue
            if active and j.kind != "cpu":
                if j.state != "paused":
                    j.state = "paused"
                    j.log("paused")
                continue
            if j.state == "paused":
                j.state = "running"
                j.log("resumed")
            j.state = "throttled" if active else "running"  # cpu only, by the branch above
            rate = 2.0 if j.state == "throttled" else 6.0
            j.done = min(j.total, j.done + rate * dt)
            if j.kind == "memory" and j.done < j.total and self.rng.random() < 0.004 * dt:
                j.state, j.evict_phase = "evicted", 1
                j.log("evicting:memory_budget")
                j.log("evicted_checkpointed")
            if j.done >= j.total:
                j.state = "completed"

    def _report(self, j: SimJob, now: float) -> dict:
        from udcs_shared.jobs import AgentJobReport, JobLogLine, JobResult

        n = int(j.done)
        result = (
            JobResult(units=n, checksum=str(sum(i * i for i in range(n))))
            if j.state == "completed"
            else None
        )
        logs = [JobLogLine(age_seconds=min(86_400, now - t), message=m) for t, m in j.logs]
        j.logs.clear()
        rep = AgentJobReport(
            job_id=j.job_id,
            attempt=j.attempt,
            state=j.state,
            units_done=n,
            cpu_seconds=j.done * 0.05,
            result=result,
            logs=logs,
            memory_bytes=2**28 if j.kind == "memory" else 2**24,
        )
        return rep.model_dump(mode="json")

    def sync_jobs(self, dt: float) -> None:
        from udcs_shared.agent_api import PROTOCOL_VERSION
        from udcs_shared.jobs import NodeJobCapacity
        from udcs_shared.protection import WorkloadClass as W

        self._progress(dt)
        now = time.monotonic()
        level = self.LEVEL[self.state]
        kinds = (
            [W.CPU]
            if level == "shared"
            else [W.CPU, W.MEMORY, W.DISK] + ([W.GPU] if self.gpu else [])
        )
        slots = max(0, 2 - len(self.jobs))
        cap = NodeJobCapacity(
            accept=slots > 0,
            slots=slots,
            kinds=kinds if slots else [],
            memory_available_mb=2048 if slots else 0,
            reason="" if slots else "all job slots in use",
        )
        body = {
            "protocol_version": PROTOCOL_VERSION,
            "reports": [self._report(j, now) for j in self.jobs.values()],
            "capacity": cap.model_dump(mode="json"),
        }
        resp = self._call("POST", "/agent/jobs/sync", body)
        if resp is None:
            return
        for jid in resp.get("acknowledged", []):
            if self.jobs.pop(jid, None):
                self.completed += 1
        for jid in resp.get("cancel", []):
            self.jobs.pop(jid, None)
        for a in resp.get("assignments", []):
            ck = a.get("checkpoint")
            job = SimJob(
                a["job_id"],
                a["attempt"],
                a["spec"]["kind"],
                a["spec"]["total_units"],
                done=float(ck["units_done"]) if ck else 0.0,
            )
            job.log("started (host)")
            self.jobs[a["job_id"]] = job

    def run(self) -> None:
        import httpx

        try:
            with httpx.Client(timeout=15) as self.client:
                self.enroll()
                last_hb, last = 0.0, time.monotonic()
                while not self.stop_ev.is_set():
                    now = time.monotonic()
                    self._advance_presence(now)
                    if now - last_hb >= HEARTBEAT_S or last_hb == 0.0:
                        self.heartbeat()
                        last_hb = now
                    self.sync_jobs(now - last)
                    last = now
                    self.stop_ev.wait(SYNC_S)
        except Exception as exc:  # noqa: BLE001  (dev tool: report and stop this node)
            print(f"[{self.hostname}] stopped: {type(exc).__name__}: {exc}")


# -- orchestration -----------------------------------------------------------------------------


def login(client, base: str, user: str) -> str:
    pw = json.loads(CREDENTIALS.read_text())[user]
    r = client.post(f"{base}{API}/auth/login", json={"username": user, "password": pw})
    r.raise_for_status()
    return r.json()["access_token"]


def make_keys(client, base: str, token: str, nodes: int, minutes: int) -> dict[str, str]:
    keys = {}
    for lab in LABS:
        r = client.post(
            f"{base}{API}/admin/enrollment-keys",
            headers={"Authorization": f"Bearer {token}"},
            json={
                "lab": lab,
                "ttl_minutes": max(30, minutes + 15),
                "max_uses": nodes,
                "auto_approve": True,
                "note": "dev fleet (simulated)",
            },
        )
        r.raise_for_status()
        keys[lab] = r.json()["key"]
    return keys


JOB_NAMES = (
    ("cpu", "protein-fold run"),
    ("cpu", "climate-ens m"),
    ("memory", "image-seg sweep"),
    ("disk", "genome-index shard"),
    ("gpu", "cnn-train epoch"),
    ("cpu", "monte-carlo batch"),
)


def submit_jobs(client, base: str, n: int) -> None:
    token = login(client, base, "ada")
    rng = random.Random(11)
    for i in range(n):
        kind, name = JOB_NAMES[i % len(JOB_NAMES)]
        r = client.post(
            f"{base}{API}/jobs",
            headers={"Authorization": f"Bearer {token}"},
            json={
                "name": f"{name} {rng.randint(2, 40)}",
                "kind": kind,
                "total_units": rng.randint(400, 1400),
                "memory_mb": 256,
            },
        )
        print(f"submitted job {i + 1}/{n} ({kind}): HTTP {r.status_code}")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--controller", default="http://127.0.0.1:8443")
    ap.add_argument("--nodes", type=int, default=6)
    ap.add_argument("--submit", type=int, default=0, help="jobs to submit as ada")
    ap.add_argument("--minutes", type=int, default=30, help="run time; 0 = until Ctrl-C")
    args = ap.parse_args()
    base = args.controller.rstrip("/")
    check_guard(base)
    print(BANNER)

    import httpx

    stop = threading.Event()
    with httpx.Client(timeout=15) as client:
        keys = make_keys(client, base, login(client, base, "admin"), args.nodes, args.minutes)
        fleet = []
        for i in range(args.nodes):
            gpu = ("RTX 3060", "GTX 1080")[i % 2] if i % 3 == 2 else None
            fleet.append(
                SimNode(
                    i,
                    base,
                    keys[LABS[1] if gpu else LABS[0]],
                    LABS[1] if gpu else LABS[0],
                    gpu,
                    stop,
                )
            )
        for n in fleet:
            n.start()
            time.sleep(0.3)
        if args.submit:
            time.sleep(2)
            submit_jobs(client, base, args.submit)
    deadline = time.monotonic() + args.minutes * 60 if args.minutes else float("inf")
    try:
        while time.monotonic() < deadline and any(n.is_alive() for n in fleet):
            stop.wait(60)
            if not stop.is_set():
                print(
                    f"{datetime.now():%H:%M:%S} nodes={sum(n.is_alive() for n in fleet)} "
                    f"running={sum(len(n.jobs) for n in fleet)} "
                    f"completed={sum(n.completed for n in fleet)} "
                    f"errors={sum(n.errors for n in fleet)}"
                )
    except KeyboardInterrupt:
        print("stopping...")
    stop.set()
    for n in fleet:
        n.join(timeout=10)
    return 0


if __name__ == "__main__":
    sys.exit(main())
