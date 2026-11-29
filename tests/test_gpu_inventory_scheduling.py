"""I-2 fix 2 is invisible to GPU scheduling.

The controller's only GPU input is `gpu_count` (nodes/service.py store_inventory), which
the scheduler reads through jobs/service.py `_node_has_gpu`. Inventories built from the
child-process GPU source must give the same `gpu_count` and fingerprint as the in-process
path, and a failed refresh must not take a GPU node's GPU work away.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from types import SimpleNamespace

from udcs_agent.discovery import collect_inventory
from udcs_agent.discovery.gpu_child import ChildGpuInventory, GpuProbeResult
from udcs_controller.jobs.service import _node_has_gpu
from udcs_controller.nodes.service import store_inventory
from udcs_shared.hardware import GpuInfo

GPU = GpuInfo(
    index=0, vendor="nvidia", name="NVIDIA GeForce RTX 3060", memory_total_bytes=12 * 2**30,
    compute_capability="8.6", driver_version="32.0.16.2124", cuda_driver_version="13.0",
)  # fmt: skip
NOW = datetime(2026, 11, 29, tzinfo=UTC)


def _node():
    return SimpleNamespace(
        id=uuid.uuid4(),
        inventory=None,
        inventory_fingerprint=None,
        hostname=None,
        agent_version=None,
    )


class _Probes:
    def __init__(self, *results):
        self.results = list(results)

    def __call__(self):
        return self.results.pop(0)


def test_child_inventory_schedules_gpu_work_like_the_in_process_path():
    node = _node()
    source = ChildGpuInventory(_Probes(GpuProbeResult(ok=True, gpus=(GPU,))), cache_seconds=0)
    inventory = collect_inventory(gpu_source=source)
    store_inventory(None, node, inventory, now=NOW)
    assert node.inventory.gpu_count == 1
    assert node.inventory.gpu_memory_total_bytes == 12 * 2**30
    assert _node_has_gpu(node)


def test_failed_refresh_keeps_gpu_scheduling():
    node = _node()
    source = ChildGpuInventory(
        _Probes(
            GpuProbeResult(ok=True, gpus=(GPU,)),
            GpuProbeResult(ok=False, error="GPU probe timed out after 15 s"),
        ),
        cache_seconds=0,
    )
    first = collect_inventory(gpu_source=source)
    assert store_inventory(None, node, first, now=NOW) is True
    refreshed = collect_inventory(gpu_source=source)  # the child failed
    assert refreshed.gpus == first.gpus and refreshed.gpu_discovery_error is None
    store_inventory(None, node, refreshed, now=NOW)
    assert node.inventory.gpu_count == 1 and _node_has_gpu(node)


def test_a_real_no_gpu_verdict_still_removes_gpu_work():
    # NVML itself says "no driver" (the child ran fine): that is a real result, as before.
    node = _node()
    source = ChildGpuInventory(
        _Probes(GpuProbeResult(ok=True, gpus=(), error="NVML unavailable: Driver Not Loaded")),
        cache_seconds=0,
    )
    store_inventory(None, node, collect_inventory(gpu_source=source), now=NOW)
    assert node.inventory.gpu_count == 0 and not _node_has_gpu(node)
