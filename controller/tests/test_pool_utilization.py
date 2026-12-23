"""G1: aggregate pool utilization in GET /resources/summary, and its privacy suppression.

The founder's rule: researchers may see aggregate CPU, GPU and occupancy, but never a
node-level value or an individual's presence. These tests pin the k threshold (for the
whole block *and* separately for GPU), the rounding grid, who counts, and that nothing
identifying reaches a student's response.
"""

from __future__ import annotations

import logging
import threading
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from pydantic import ValidationError

from udcs_controller.auth.permissions import Role
from udcs_controller.config import Settings
from udcs_controller.nodes.models import Node
from udcs_controller.nodes.schemas import PoolUtilization
from udcs_controller.nodes.service import (
    INVALID_STORED_WARNING_INTERVAL,
    UTILIZATION_CACHE_TTL,
    UtilizationCache,
    _WarnLimiter,
)
from udcs_shared.agent_api import PROTOCOL_VERSION
from udcs_shared.hardware import HardwareInventory
from udcs_shared.protection import GpuUsageSplit, UsageSplit
from udcs_shared.telemetry import ResourceUsage

API = "/api/v1"
GIB = 2**30
K = 5  # Settings default summary_min_nodes

OLD_SUMMARY_FIELDS = {
    "generated_at",
    "online_nodes",
    "offline_nodes",
    "maintenance_nodes",
    "pending_nodes",
    "total_logical_cores",
    "total_memory_bytes",
    "available_memory_bytes",
    "gpu_count",
    "gpu_memory_total_bytes",
    "gpu_models",
}


def _split(total: float, udcs: float) -> UsageSplit:
    return UsageSplit(total=total, udcs=udcs, non_udcs=max(0.0, total - udcs))


def usage(
    cpu: tuple[float, float] = (20.0, 10.0),
    mem_gib: tuple[float, float] = (8.0, 2.0),
    gpus: tuple[tuple[float, float], ...] = ((30.0, 20.0),),
    luid_prefix: str = "0x00000000-0000",
) -> ResourceUsage:
    """cpu = (total, udcs) percent; mem_gib = (total used, udcs) GiB; gpus = (total, udcs)."""
    return ResourceUsage(
        cpu_percent=_split(*cpu),
        memory_bytes=_split(mem_gib[0] * GIB, mem_gib[1] * GIB),
        gpus=[
            GpuUsageSplit(
                adapter=f"{luid_prefix}-{i:04x}",
                utilization_percent=_split(total, udcs),
                dedicated_memory_bytes=_split(GIB, 0),
            )
            for i, (total, udcs) in enumerate(gpus)
        ],
    )


@dataclass
class FleetNode:
    node_id: str
    headers: dict[str, str]
    inventory: HardwareInventory


@pytest.fixture
def fleet(enroll, heartbeat, inventory_factory, telemetry_factory):
    """add(...) enrolls an auto-approved node and sends one heartbeat; report(...) resends."""
    added: list[FleetNode] = []

    def report(
        node: FleetNode,
        *,
        usage: ResourceUsage | None,
        interactive_state: str = "no_user",
        **telemetry: Any,
    ):
        response = heartbeat(
            node.headers,
            node.inventory,
            telemetry_factory(usage=usage, interactive_state=interactive_state, **telemetry),
        )
        assert response.status_code == 200, response.text
        return response

    def add(
        *,
        usage: ResourceUsage | None = None,
        interactive_state: str = "no_user",
        cores: int = 20,
        hostname: str | None = None,
        token: str | None = None,
    ) -> FleetNode:
        inventory = inventory_factory(hostname=hostname or f"lab-x-{len(added):02d}")
        if cores != inventory.cpu.logical_cores:
            cpu = inventory.cpu.model_copy(update={"logical_cores": cores})
            inventory = inventory.model_copy(update={"cpu": cpu})
        body, headers, inventory = enroll(inventory, token=token)
        node = FleetNode(body["node_id"], headers, inventory)
        added.append(node)
        report(node, usage=usage, interactive_state=interactive_state)
        return node

    add.report = report  # type: ignore[attr-defined]
    return add


def _summary(client, headers, *, cached: bool = False) -> dict[str, Any]:
    """Most tests change the fleet between reads, so they bypass the ~15 s G1 cache;
    the cache tests below pass cached=True."""
    if not cached:
        client.app.state.utilization_cache.clear()
    response = client.get(f"{API}/resources/summary", headers=headers)
    assert response.status_code == 200, response.text
    return response.json()


def _util(client, headers) -> dict[str, Any]:
    return _summary(client, headers)["utilization"]


def _leaves(value: Any, path: str = "") -> list[tuple[str, Any]]:
    if isinstance(value, dict):
        return [leaf for k, v in value.items() for leaf in _leaves(v, f"{path}.{k}")]
    if isinstance(value, list):
        return [leaf for i, v in enumerate(value) for leaf in _leaves(v, f"{path}[{i}]")]
    return [(path, value)]


# Flags and configuration: the only leaves allowed to be non-null while suppressed.
NON_VALUE_LEAVES = {".suppressed", ".k", ".gpu.suppressed"}


def _assert_fully_suppressed(util: dict[str, Any]) -> None:
    assert util["suppressed"] is True
    assert util["gpu"]["suppressed"] is True
    assert util["k"] == K
    for path, value in _leaves(util):
        if path not in NON_VALUE_LEAVES:
            assert value is None, f"{path} = {value!r} leaks while suppressed"


def _start_running_job(client, student_headers, node: FleetNode) -> str:
    job = client.post(
        f"{API}/jobs", headers=student_headers, json={"kind": "cpu", "total_units": 10}
    ).json()
    sync = client.post(
        f"{API}/agent/jobs/sync",
        headers=node.headers,
        json={
            "protocol_version": PROTOCOL_VERSION,
            "reports": [],
            "capacity": {"accept": True, "slots": 1, "kinds": ["cpu"], "memory_available_mb": 8192},
        },
    ).json()
    [assignment] = sync["assignments"]
    assert assignment["job_id"] == job["id"]
    response = client.post(
        f"{API}/agent/jobs/sync",
        headers=node.headers,
        json={
            "protocol_version": PROTOCOL_VERSION,
            "reports": [
                {
                    "job_id": assignment["job_id"],
                    "attempt": assignment["attempt"],
                    "state": "running",
                    "units_done": 1,
                }
            ],
            "capacity": {"accept": False, "slots": 0, "kinds": [], "memory_available_mb": 0},
        },
    )
    assert response.status_code == 200, response.text
    state = client.get(f"{API}/jobs/{job['id']}", headers=student_headers).json()["state"]
    assert state == "running"
    return job["id"]


# -- the k threshold ----------------------------------------------------------------------


def test_suppressed_below_k_and_shown_at_k(client, student_headers, fleet):
    # Every sub-block has something to leak at k-1: GPUs, presence and a running job.
    nodes = [fleet(usage=usage(), interactive_state="active") for _ in range(K - 1)]
    _start_running_job(client, student_headers, nodes[0])

    below = _util(client, student_headers)
    _assert_fully_suppressed(below)

    fleet(usage=usage(), interactive_state="active")
    at_k = _util(client, student_headers)
    assert at_k["suppressed"] is False and at_k["k"] == K
    assert at_k["nodes_reporting"] == K
    assert at_k["cpu"] == {"udcs_percent": 10, "total_percent": 20}
    # Memory as a share of the counted nodes' RAM (5 x 32 GiB): used 40/160 = 25% -> 30
    # (half up), UDCS 10/160 = 6.25% -> 10.
    assert at_k["memory"] == {"udcs_percent": 10, "total_percent": 30}
    assert at_k["gpu"] == {
        "suppressed": False,
        "gpus_reporting": K,
        "udcs_percent": 20,
        "total_percent": 30,
    }
    assert at_k["occupancy"] == {"in_use_locally": 5, "of_nodes": 5}
    assert at_k["jobs_running"] == 5  # 1 running job, rounded up to the 5 floor


def test_suppression_returns_when_a_node_drops_below_k(client, student_headers, fleet, clock):
    nodes = [fleet(usage=usage()) for _ in range(K)]
    assert _util(client, student_headers)["suppressed"] is False

    clock.advance(minutes=5)  # every node goes offline ...
    for node in nodes[:-1]:  # ... and all but one come back
        fleet.report(node, usage=usage())
    _assert_fully_suppressed(_util(client, student_headers))


def test_gpu_block_suppressed_independently(client, student_headers, fleet):
    gpu_nodes = [fleet(usage=usage(gpus=((90.0, 80.0),))) for _ in range(K - 1)]
    cpu_only = fleet(usage=usage(gpus=()))

    util = _util(client, student_headers)
    assert util["suppressed"] is False and util["cpu"]["total_percent"] == 20
    # k-1 GPU nodes: nothing about them, not even how many adapters report.
    assert util["gpu"] == {
        "suppressed": True,
        "gpus_reporting": None,
        "udcs_percent": None,
        "total_percent": None,
    }

    # Adapters on a node do not count as nodes: one node with many GPUs can't lift it.
    fleet.report(gpu_nodes[0], usage=usage(gpus=((90.0, 80.0),) * 8))
    assert _util(client, student_headers)["gpu"]["suppressed"] is True

    fleet.report(cpu_only, usage=usage(gpus=((10.0, 0.0),)))
    gpu = _util(client, student_headers)["gpu"]
    assert gpu["suppressed"] is False
    assert gpu["gpus_reporting"] == 8 + 3 + 1
    # Mean over all 12 adapters: total (11*90 + 10) / 12 = 83.3 -> 80; udcs 880/12 = 73.3 -> 70.
    assert gpu["total_percent"] == 80 and gpu["udcs_percent"] == 70


# -- aggregation and rounding -------------------------------------------------------------


def test_cpu_weighted_by_cores_and_rounded(client, student_headers, fleet):
    for _ in range(4):
        fleet(usage=usage(cpu=(10.0, 0.0)), cores=4)
    fleet(usage=usage(cpu=(90.0, 60.0)), cores=16)
    cpu = _util(client, student_headers)["cpu"]
    # Weighted: total (4*4*10 + 16*90) / 32 = 50, udcs 16*60/32 = 30.
    # An unweighted mean would give 26 -> 30 and 12 -> 10.
    assert cpu == {"udcs_percent": 30, "total_percent": 50}


def test_cpu_rounding_is_half_up_and_clamped(client, student_headers, fleet):
    nodes = [fleet(usage=usage(cpu=(24.0, 5.0))) for _ in range(K)]
    assert _util(client, student_headers)["cpu"] == {"udcs_percent": 10, "total_percent": 20}

    # UsageSplit has no upper bound: a lying node can't push a mean past 100.
    fleet.report(nodes[0], usage=usage(cpu=(10_000.0, 10_000.0)))
    cpu = _util(client, student_headers)["cpu"]
    # (100 + 4*24) / 5 = 39.2 -> 40; udcs (100 + 4*5) / 5 = 24 -> 20.
    assert cpu == {"udcs_percent": 20, "total_percent": 40}


def test_memory_is_a_percent_of_counted_ram_clamped_and_rounded(client, student_headers, fleet):
    nodes = [fleet(usage=usage(mem_gib=(9.5, 4.9))) for _ in range(K)]
    memory = _util(client, student_headers)["memory"]
    # Each node has 32 GiB: used 9.5/32 = 29.7% -> 30, UDCS 4.9/32 = 15.3% -> 20.
    assert memory == {"udcs_percent": 20, "total_percent": 30}

    # A lying node's memory is capped at the RAM its own snapshot reports (32 GiB).
    fleet.report(nodes[0], usage=usage(mem_gib=(10_000.0, 10_000.0)))
    memory = _util(client, student_headers)["memory"]
    # used (32 + 4*9.5) / 160 = 43.75% -> 40; UDCS (32 + 4*4.9) / 160 = 32.25% -> 30.
    assert memory == {"udcs_percent": 30, "total_percent": 40}


def test_memory_percent_is_weighted_by_each_nodes_ram(client, student_headers, fleet):
    nodes = [fleet(usage=usage(mem_gib=(8.0, 0.0))) for _ in range(K)]
    big = 128 * GIB
    fleet.report(
        nodes[0],
        usage=usage(mem_gib=(96.0, 64.0)),
        memory_total_bytes=big,
        memory_available_bytes=big - 96 * GIB,
    )
    memory = _util(client, student_headers)["memory"]
    # RAM 128 + 4*32 = 256 GiB; used 96 + 4*8 = 128 -> 50%; UDCS 64 -> 25% -> 30.
    # An unweighted mean of per-node percentages would give (75 + 4*25) / 5 = 35 -> 40.
    assert memory == {"udcs_percent": 30, "total_percent": 50}


def test_memory_block_has_no_byte_values(client, student_headers, fleet):
    for _ in range(K):
        fleet(usage=usage(mem_gib=(5.25, 1.2)))
    memory = _util(client, student_headers)["memory"]
    assert set(memory) == {"udcs_percent", "total_percent"}
    assert memory == {"udcs_percent": 0, "total_percent": 20}  # 3.75% -> 0, 16.4% -> 20


def test_occupancy_rounded_and_zero_only_when_zero(client, student_headers, fleet):
    nodes = [fleet(usage=usage()) for _ in range(K + 2)]  # 7 nodes, nobody present
    assert _util(client, student_headers)["occupancy"] == {"in_use_locally": 0, "of_nodes": 5}

    seen = {}
    for active in range(1, len(nodes) + 1):
        fleet.report(nodes[active - 1], usage=usage(), interactive_state="active")
        seen[active] = _util(client, student_headers)["occupancy"]["in_use_locally"]
    # One person sitting down is invisible except at a rounding boundary (7 -> 8 here).
    assert seen == {1: 5, 2: 5, 3: 5, 4: 5, 5: 5, 6: 5, 7: 5}

    fleet(usage=usage(), interactive_state="active")  # 8 nodes, 8 active
    assert _util(client, student_headers)["occupancy"] == {"in_use_locally": 10, "of_nodes": 10}


def test_nodes_reporting_is_rounded_like_of_nodes(client, student_headers, fleet):
    # An exact count would show one node joining or leaving between two polls; the
    # rounded one moves only at a boundary of 5, exactly like occupancy.of_nodes.
    seen = {}
    for n in range(1, 11):  # 10: the per-minute enrollment limit
        fleet(usage=usage())
        if n >= K:
            util = _util(client, student_headers)
            assert util["nodes_reporting"] == util["occupancy"]["of_nodes"], n
            seen[n] = util["nodes_reporting"]
    assert seen == {5: 5, 6: 5, 7: 5, 8: 10, 9: 10, 10: 10}


@pytest.mark.parametrize("state", ["locked", "idle", "no_user"])
def test_only_active_counts_as_in_use(client, student_headers, fleet, state):
    for _ in range(K):
        fleet(usage=usage(), interactive_state=state)
    assert _util(client, student_headers)["occupancy"]["in_use_locally"] == 0


def test_jobs_running_counts_counted_nodes_only_with_the_same_rounding(
    client, student_headers, fleet
):
    nodes = [fleet(usage=usage()) for _ in range(K + 1)]
    assert _util(client, student_headers)["jobs_running"] == 0

    _start_running_job(client, student_headers, nodes[0])
    assert _util(client, student_headers)["jobs_running"] == 5

    # The node keeps heartbeating but stops reporting usage: it no longer counts, and
    # neither does the job running on it.
    fleet.report(nodes[0], usage=None)
    util = _util(client, student_headers)
    assert util["nodes_reporting"] == K
    assert util["jobs_running"] == 0


# -- who counts ---------------------------------------------------------------------------


def test_nodes_without_usage_are_excluded_from_nodes_reporting(client, student_headers, fleet):
    for _ in range(K - 1):
        fleet(usage=usage())
    fleet(usage=None)  # online and active, but an older agent: no usage split
    summary = _summary(client, student_headers)
    assert summary["online_nodes"] == K  # existing field: unchanged semantics
    _assert_fully_suppressed(summary["utilization"])

    fleet(usage=usage())
    assert _util(client, student_headers)["nodes_reporting"] == K


def test_maintenance_pending_revoked_and_offline_nodes_do_not_count(
    client, student_headers, admin_headers, fleet, new_enrollment_key, clock
):
    good = [fleet(usage=usage()) for _ in range(K - 1)]

    maintenance = fleet(usage=usage())
    response = client.post(
        f"{API}/admin/nodes/{maintenance.node_id}/state",
        headers=admin_headers,
        json={"admin_state": "maintenance"},
    )
    assert response.status_code == 200
    fleet.report(maintenance, usage=usage())  # still online, still reporting

    fleet(usage=usage(), token=new_enrollment_key(auto_approve=False))  # pending

    revoked = fleet(usage=usage())
    response = client.post(f"{API}/admin/nodes/{revoked.node_id}/revoke", headers=admin_headers)
    assert response.status_code == 200, response.text

    fleet(usage=usage())  # goes offline: it never reports again
    clock.advance(minutes=5)
    for node in good:
        fleet.report(node, usage=usage())
    fleet.report(maintenance, usage=usage())

    _assert_fully_suppressed(_util(client, student_headers))
    fleet(usage=usage())
    assert _util(client, student_headers)["nodes_reporting"] == K


def test_invalid_stored_telemetry_is_excluded(app, client, student_headers, fleet):
    nodes = [fleet(usage=usage()) for _ in range(K)]
    assert _util(client, student_headers)["suppressed"] is False
    with app.state.sessionmaker() as db:
        node = db.get(Node, uuid.UUID(nodes[0].node_id))
        node.latest_telemetry = {**node.latest_telemetry, "cpu_percent": 900}  # schema drift
        db.commit()
    _assert_fully_suppressed(_util(client, student_headers))


# -- configuration ------------------------------------------------------------------------


def test_k_is_configurable_and_reported(app, client, student_headers, fleet):
    app.state.settings.summary_min_nodes = 2
    fleet(usage=usage())
    util = _util(client, student_headers)
    assert util["suppressed"] is True and util["k"] == 2 and util["nodes_reporting"] is None
    fleet(usage=usage())
    util = _util(client, student_headers)
    assert util["suppressed"] is False and util["k"] == 2
    # Small fleets still read "about 5": the count is on the same grid as of_nodes.
    assert util["nodes_reporting"] == 5 and util["occupancy"]["of_nodes"] == 5


def test_summary_min_nodes_setting(monkeypatch):
    assert Settings(database_url="sqlite://").summary_min_nodes == 5
    monkeypatch.setenv("UDCS_SUMMARY_MIN_NODES", "12")
    assert Settings(database_url="sqlite://").summary_min_nodes == 12
    for bad in ("1", "0", "-3", "1001"):
        monkeypatch.setenv("UDCS_SUMMARY_MIN_NODES", bad)
        with pytest.raises(ValidationError):
            Settings(database_url="sqlite://")


# -- privacy of the response --------------------------------------------------------------

UTILIZATION_SHAPE = {
    ".suppressed",
    ".k",
    ".nodes_reporting",
    ".cpu.udcs_percent",
    ".cpu.total_percent",
    ".memory.udcs_percent",
    ".memory.total_percent",
    ".gpu.suppressed",
    ".gpu.gpus_reporting",
    ".gpu.udcs_percent",
    ".gpu.total_percent",
    ".occupancy.in_use_locally",
    ".occupancy.of_nodes",
    ".jobs_running",
}


def test_student_response_has_no_identity_or_per_node_values(
    client, student_headers, fleet, make_user, login
):
    # Distinctive per-node values: none of them may survive into the response.
    values = [(37.3, 11.1), (41.7, 13.9), (58.1, 17.3), (63.9, 19.7), (71.3, 23.9), (83.7, 29.3)]
    nodes = []
    for i, (cpu_total, cpu_udcs) in enumerate(values):
        nodes.append(
            fleet(
                usage=usage(
                    cpu=(cpu_total, cpu_udcs),
                    mem_gib=(3.37 + i, 1.13 + i / 7),
                    gpus=((cpu_total, cpu_udcs),),
                    luid_prefix=f"LUID-SECRET-{i}",
                ),
                interactive_state="active" if i % 2 else "locked",
                hostname=f"secret-host-{i}",
                cores=4 + i,
            )
        )
    _start_running_job(client, student_headers, nodes[2])

    make_user("researcher1", Role.RESEARCHER)
    for headers in (student_headers, login("researcher1")):
        response = client.get(f"{API}/resources/summary", headers=headers)
        assert response.status_code == 200
        text = response.text
        for node in nodes:
            assert node.node_id not in text
            assert node.node_id.replace("-", "") not in text
            assert node.inventory.os.hostname not in text
        for needle in ("secret-host", "LUID-SECRET", "CS Lab B", "10.20.30.40", "testclient"):
            assert needle not in text, needle

        util = response.json()["utilization"]
        assert util["suppressed"] is False and util["gpu"]["suppressed"] is False
        leaves = dict(_leaves(util))
        assert set(leaves) == UTILIZATION_SHAPE  # no per-node lists, no extra keys
        for path, value in leaves.items():
            if path in NON_VALUE_LEAVES:
                continue
            assert isinstance(value, int) and not isinstance(value, bool), path
            if path.endswith("_percent"):
                assert value % 10 == 0 and 0 <= value <= 100, (path, value)
            elif path in {
                ".nodes_reporting",
                ".occupancy.in_use_locally",
                ".occupancy.of_nodes",
                ".jobs_running",
            }:
                assert value % 5 == 0, (path, value)
            else:  # the one exact count (adapters), only ever shown at or above k nodes
                assert path == ".gpu.gpus_reporting", path
                assert value >= K, (path, value)


def test_existing_summary_fields_unchanged(client, student_headers, fleet):
    # Same fleet as test_nodes.test_resource_summary_aggregates_without_identities,
    # now with usage reported: the old fields keep their values.
    fleet(usage=usage(), hostname="lab-a-01")
    fleet(usage=usage(), hostname="lab-a-02")
    summary = _summary(client, student_headers)
    assert set(summary) == OLD_SUMMARY_FIELDS | {"utilization"}
    assert summary["online_nodes"] == 2
    assert summary["offline_nodes"] == 0
    assert summary["maintenance_nodes"] == 0
    assert summary["pending_nodes"] == 0
    assert summary["gpu_count"] == 2
    assert summary["total_logical_cores"] == 40
    assert summary["total_memory_bytes"] == 64 * GIB
    assert summary["available_memory_bytes"] == 40 * GIB
    assert summary["gpu_memory_total_bytes"] == 24 * GIB
    assert summary["gpu_models"] == [
        {
            "name": "NVIDIA GeForce RTX 3060",
            "memory_total_bytes": 12 * GIB,
            "compute_capability": "8.6",
            "count": 2,
        }
    ]
    _assert_fully_suppressed(summary["utilization"])


def test_empty_pool_is_suppressed(client, student_headers):
    _assert_fully_suppressed(_util(client, student_headers))


# -- L4: the G1 block is cached per process on the app clock ---------------------------


def test_utilization_cached_for_15_seconds_on_the_app_clock(client, student_headers, fleet, clock):
    assert UTILIZATION_CACHE_TTL == timedelta(seconds=15)
    nodes = [fleet(usage=usage()) for _ in range(K)]
    first = _summary(client, student_headers)
    assert first["utilization"]["suppressed"] is False

    fleet.report(nodes[0], usage=None)  # the pool drops below k ...
    fleet(usage=None)  # ... and a node joins (no usage, so it never counts)
    clock.advance(seconds=14)
    cached = _summary(client, student_headers, cached=True)
    assert cached["utilization"] == first["utilization"]  # ... but polls within 15 s agree
    assert cached["online_nodes"] == K + 1  # the pre-existing fields stay live

    # The app clock, not wall time, ages the entry: this runs well inside 15 real seconds.
    clock.advance(seconds=1)
    _assert_fully_suppressed(_summary(client, student_headers, cached=True)["utilization"])


def test_utilization_cache_is_keyed_on_k(app, client, student_headers, fleet):
    for _ in range(3):
        fleet(usage=usage())
    _assert_fully_suppressed(_summary(client, student_headers, cached=True)["utilization"])
    app.state.settings.summary_min_nodes = 3
    util = _summary(client, student_headers, cached=True)["utilization"]
    assert util["suppressed"] is False and util["k"] == 3


def _computed(value: int):
    calls: list[int] = []

    def compute() -> PoolUtilization:
        calls.append(value)
        return PoolUtilization(suppressed=False, k=value)

    return calls, compute


def test_utilization_cache_unit():
    t0 = datetime(2026, 1, 5, 9, 0, tzinfo=UTC)
    cache = UtilizationCache(ttl=timedelta(seconds=15))
    calls, compute = _computed(5)
    first = cache.get(5, t0, compute)
    assert cache.get(5, t0 + timedelta(seconds=14.9), compute) is first
    assert calls == [5]
    cache.get(5, t0 + timedelta(seconds=15), compute)  # expired
    assert calls == [5, 5]
    cache.get(5, t0 - timedelta(seconds=1), compute)  # the clock went back: recompute
    assert calls == [5, 5, 5]
    cache.get(6, t0 - timedelta(seconds=1), compute)  # another k
    assert calls == [5, 5, 5, 5]
    cache.clear()
    cache.get(6, t0 - timedelta(seconds=1), compute)
    assert len(calls) == 5


def test_utilization_cache_computes_once_under_concurrency():
    t0 = datetime(2026, 1, 5, 9, 0, tzinfo=UTC)
    cache = UtilizationCache(ttl=timedelta(seconds=15))
    started = threading.Barrier(8)
    calls: list[int] = []
    gate = threading.Event()

    def compute() -> PoolUtilization:
        calls.append(1)
        gate.wait(5)  # hold the lock while the others pile up behind it
        return PoolUtilization(suppressed=False, k=5)

    results: list[PoolUtilization] = []

    def worker() -> None:
        started.wait(5)
        results.append(cache.get(5, t0, compute))

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for thread in threads:
        thread.start()
    gate.set()
    for thread in threads:
        thread.join(10)
    assert calls == [1]
    assert len(results) == 8 and all(r is results[0] for r in results)


# -- L4: the "stored telemetry no longer validates" warning is rate limited --------------


def _invalid_warnings(caplog) -> list[logging.LogRecord]:
    return [
        r
        for r in caplog.records
        if r.name == "udcs_controller.nodes.service" and "no longer validates" in r.getMessage()
    ]


def test_invalid_telemetry_warning_once_per_node_across_polls(
    app, client, student_headers, admin_headers, fleet, clock, caplog
):
    caplog.set_level(logging.WARNING, logger="udcs_controller.nodes.service")
    nodes = [fleet(usage=usage()) for _ in range(K + 1)]
    with app.state.sessionmaker() as db:
        for bad in nodes[:2]:
            node = db.get(Node, uuid.UUID(bad.node_id))
            node.latest_telemetry = {**node.latest_telemetry, "cpu_percent": 900}
        db.commit()
    for _ in range(3):
        _summary(client, student_headers)
        clock.advance(seconds=16)
    assert client.get(f"{API}/admin/nodes", headers=admin_headers).status_code == 200
    warned = _invalid_warnings(caplog)
    assert len(warned) == 2  # one per node, not one per poll or per listing
    assert {r.node_id for r in warned} == {nodes[0].node_id, nodes[1].node_id}


def test_warn_limiter_window_is_per_key_and_uses_the_given_clock():
    assert INVALID_STORED_WARNING_INTERVAL == timedelta(minutes=10)
    t0 = datetime(2026, 1, 5, 9, 0, tzinfo=UTC)
    limiter = _WarnLimiter(timedelta(minutes=10), max_keys=3)
    assert limiter.allow("a", t0)
    assert not limiter.allow("a", t0 + timedelta(minutes=9, seconds=59))
    assert limiter.allow("b", t0 + timedelta(minutes=1))
    assert limiter.allow("a", t0 + timedelta(minutes=10))
    assert limiter.allow("a", t0 - timedelta(minutes=1))  # clock went back: not muted forever
    for key in ("c", "d", "e", "f"):  # bounded: old keys are dropped, never unbounded growth
        assert limiter.allow(key, t0 + timedelta(minutes=30))
    assert len(limiter) <= 3
