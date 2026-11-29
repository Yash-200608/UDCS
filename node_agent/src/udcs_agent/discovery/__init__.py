"""Hardware discovery: produces a validated `HardwareInventory`."""

from __future__ import annotations

from collections.abc import Callable

from udcs_agent import __version__
from udcs_agent.discovery import system
from udcs_agent.discovery.nvidia import Nvml
from udcs_shared.hardware import GpuInfo, HardwareInventory

GpuSource = Callable[[], tuple[list[GpuInfo], str | None]]


def collect_inventory(
    nvml: Nvml | None = None, *, gpu_source: GpuSource | None = None
) -> HardwareInventory:
    """GPUs come from `gpu_source` when given (the service: a child process, so NVML never
    loads in it), otherwise from `nvml` in this process (the CLI)."""
    if gpu_source is not None:
        gpus, error = gpu_source()
    elif nvml is not None:
        nvml.ensure_started()
        gpus = nvml.gpu_inventory()
        error = nvml.error
    else:
        raise ValueError("collect_inventory needs nvml or gpu_source")
    if error is None and not gpus:
        error = "NVML reported no NVIDIA GPUs"
    return HardwareInventory(
        agent_version=__version__,
        os=system.discover_os(),
        cpu=system.discover_cpu(),
        memory=system.discover_memory(),
        disks=system.discover_disks(),
        network_interfaces=system.discover_network_interfaces(),
        gpus=gpus,
        gpu_discovery_error=error,
    )
