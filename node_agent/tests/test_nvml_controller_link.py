"""I-2 fixes 1 and 2, end to end: the enrolled agent against a local fake controller.

A real ControllerClient talks plain HTTP to a fake controller on 127.0.0.1, so the
runner's real inventory -> heartbeat(telemetry) -> job-sync cycle runs. Since fix 2 the
service never uses NVML: its GPU inventory comes from a child process (injected here as a
controllable source), heartbeat telemetry carries no NVML GPU entries, and PDH usage is
unchanged. One test runs the enrolled agent in its own process and proves that process
never imports pynvml or loads nvml.dll. The Nvml-level tests (used by the CLI and by the
child itself) stay.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
import traceback
from pathlib import Path

import pytest

from udcs_agent.discovery.gpu_child import ChildGpuInventory, GpuProbeResult
from udcs_agent.discovery.nvidia import Nvml
from udcs_shared.hardware import GpuInfo

_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:  # --import-mode=importlib: make the sibling helper importable
    sys.path.insert(0, str(_HERE))
from fake_controller import EnrolledAgent, FakeController, wait_for  # noqa: E402

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="AgentApp's Windows service path")

GPU = GpuInfo(index=0, vendor="nvidia", name="GeForce GT 730", memory_total_bytes=2 * 2**30)


def _controllable(fake_pynvml):
    """A fake pynvml whose init / device count can fail on demand; counts and records
    which code path (collect_inventory or gpu_telemetry) called nvmlInit."""
    module = fake_pynvml()
    state = {"init_fails": False, "count_fails": False}
    calls = {"init": 0, "shutdown": 0, "initiators": []}
    count = module.nvmlDeviceGetCount

    def init():
        calls["init"] += 1
        names = [f.name for f in traceback.extract_stack()]
        calls["initiators"].append(
            next((n for n in reversed(names) if n in ("collect_inventory", "gpu_telemetry")), "?")
        )
        if state["init_fails"]:
            raise module.NVMLError("Driver Not Loaded")

    def device_count():
        if state["count_fails"]:
            raise module.NVMLError("GPU is lost")
        return count()

    def shutdown():
        calls["shutdown"] += 1

    module.nvmlInit, module.nvmlDeviceGetCount, module.nvmlShutdown = init, device_count, shutdown
    return module, state, calls


class _SwitchableProbe:
    """Stands in for the child process: answers GOOD, or fails like a crashed/timed-out
    child, as the test says."""

    def __init__(self) -> None:
        self.mode = "good"
        self.calls = 0

    def __call__(self) -> GpuProbeResult:
        self.calls += 1
        if self.mode == "good":
            return GpuProbeResult(ok=True, gpus=(GPU,))
        if self.mode == "nogpu":  # the child ran; NVML confirmed there is no NVIDIA GPU
            return GpuProbeResult(ok=True, gpus=(), error="NVML unavailable: Driver Not Loaded")
        if self.mode == "raise":  # a bug or a pathological answer inside the probe
            raise RecursionError("maximum recursion depth exceeded")
        return GpuProbeResult(ok=False, error="GPU probe timed out after 15 s")


@pytest.fixture
def fast_link(monkeypatch):
    """Heartbeat every 0.2 s instead of the protocol minimum of 5 s (test only)."""
    from udcs_agent import runner

    monkeypatch.setattr(runner, "clamp_interval", lambda _seconds: 0.2)
    return runner


@pytest.fixture
def probe(monkeypatch):
    """Inject a controllable child-probe stand-in into the agent's GPU source."""
    from udcs_agent.app import AgentApp

    stand_in = _SwitchableProbe()
    monkeypatch.setattr(
        AgentApp, "_gpu_source", lambda self: ChildGpuInventory(stand_in, cache_seconds=0)
    )
    return stand_in


# -- the enrolled service, in this process (probe injected) ----------------------------------


def test_service_inventory_comes_from_the_probe_and_telemetry_has_no_nvml(
    tmp_path, monkeypatch, fake_pynvml, fast_link, probe
):
    from udcs_agent.app import EXIT_OK

    module, _state, calls = _controllable(fake_pynvml)
    monkeypatch.setitem(sys.modules, "pynvml", module)  # would count any in-process use
    with FakeController() as controller, EnrolledAgent(tmp_path, controller) as agent:
        assert wait_for(lambda: len(controller.heartbeats) >= 6), "no heartbeat cycle"
        assert controller.inventories[0] == 1  # gpu_count for the scheduler: unchanged
        assert all(n == 0 for n in controller.heartbeats)  # no NVML runtime telemetry
        # PDH usage is still sent once the governor has ticked (before that it is null, as
        # before this change) and stays present from then on.
        assert wait_for(lambda: any(u is not None for u in controller.usage_gpus))
        first = next(i for i, u in enumerate(controller.usage_gpus) if u is not None)
        assert wait_for(lambda: len(controller.usage_gpus) >= first + 3)
        assert all(u is not None for u in controller.usage_gpus[first:])
        assert controller.syncs >= 1 and not controller.unknown
        assert probe.calls >= 1
    assert agent.result["code"] == EXIT_OK
    assert calls["init"] == 0 and calls["shutdown"] == 0  # NVML never used in-process


def test_probe_failure_at_start_does_not_crash_and_is_explicit(tmp_path, fast_link, probe):
    from udcs_agent.app import EXIT_OK

    probe.mode = "fail"
    with FakeController() as controller, EnrolledAgent(tmp_path, controller) as agent:
        assert wait_for(lambda: len(controller.heartbeats) >= 5), "heartbeats stopped"
        assert controller.inventories[0] == 0
        assert "timed out" in (controller.inventory_errors[0] or "")  # never a silent zero
    assert agent.result["code"] == EXIT_OK


def test_probe_raising_at_start_does_not_crash_the_service(tmp_path, fast_link, probe):
    # D2: the first probe runs during controller-link setup, before the governor starts;
    # an escaping exception there would have ended AgentApp.run() (a service restart loop).
    from udcs_agent.app import EXIT_OK

    probe.mode = "raise"
    with FakeController() as controller, EnrolledAgent(tmp_path, controller) as agent:
        assert wait_for(lambda: len(controller.heartbeats) >= 5), "the link did not run"
        assert controller.inventories[0] == 0
        assert "raised RecursionError" in (controller.inventory_errors[0] or "")
    assert agent.result["code"] == EXIT_OK


def test_transient_probe_failure_keeps_the_known_good_inventory(
    tmp_path, monkeypatch, fast_link, probe
):
    from udcs_agent.app import EXIT_OK

    monkeypatch.setattr(fast_link.AgentRunner, "INVENTORY_REFRESH_SECONDS", 0.3)
    with FakeController() as controller, EnrolledAgent(tmp_path, controller) as agent:
        assert wait_for(lambda: len(controller.heartbeats) >= 3)
        assert controller.inventories == [1]
        probe.mode = "fail"  # the child crashes / times out at the next refreshes
        failed_from = probe.calls
        assert wait_for(lambda: probe.calls >= failed_from + 3), "refresh did not run"
        probe.mode = "good"
        assert wait_for(lambda: probe.calls >= failed_from + 5)
        # No inventory with 0 GPUs was ever sent: the fingerprint never changed.
        assert controller.inventories == [1]
    assert agent.result["code"] == EXIT_OK


# -- GPU capability follows the latest valid inventory ----------------------------------------


@pytest.fixture
def gpu_eligible(monkeypatch, fast_link, probe):
    """Pin the governor's admission view to OPEN (test only), so each real job-sync request
    shows whether the agent offers GPU work, and refresh inventory every 0.3 s."""
    from udcs_agent.governor.engine import AdmissionView, Governor
    from udcs_shared.protection import ProtectionLevel, ProtectionPolicy

    policy = ProtectionPolicy()
    view = AdmissionView(
        level=ProtectionLevel.OPEN,
        reasons=frozenset(),
        maintenance=False,
        envelope=policy.envelopes[ProtectionLevel.OPEN],
        memory_total_bytes=16 * 2**30,
        udcs_memory_bytes=0,
    )
    assert view.envelope.allow_gpu_class  # otherwise the offer could never include GPU
    monkeypatch.setattr(Governor, "admission_view", lambda self: view)
    monkeypatch.setattr(fast_link.AgentRunner, "INVENTORY_REFRESH_SECONDS", 0.3)
    return probe


def _offers_gpu(controller: FakeController) -> bool | None:
    return ("gpu" in controller.sync_kinds[-1]) if controller.sync_kinds else None


def _consistent(controller: FakeController) -> bool:
    # 4: the agent offers GPU work exactly when its last uploaded inventory has GPUs
    # (the controller's gpu_count, which its scheduler requires for GPU jobs).
    return bool(controller.inventories) and _offers_gpu(controller) == (
        controller.inventories[-1] > 0
    )


def test_gpu_capability_recovers_after_an_initial_probe_failure(tmp_path, gpu_eligible):
    from udcs_agent.app import EXIT_OK

    gpu_eligible.mode = "fail"  # 1: the very first child probe fails
    with FakeController() as controller, EnrolledAgent(tmp_path, controller) as agent:
        assert wait_for(lambda: len(controller.sync_kinds) >= 3)
        assert controller.inventories == [0] and "timed out" in controller.inventory_errors[0]
        assert _offers_gpu(controller) is False and _consistent(controller)
        gpu_eligible.mode = "good"  # a later refresh finds the GPU: no agent restart
        assert wait_for(lambda: controller.inventories[-1] == 1), "refresh did not find the GPU"
        assert wait_for(lambda: _offers_gpu(controller) is True), "GPU work never offered"
        assert _consistent(controller)
    assert agent.result["code"] == EXIT_OK


def test_confirmed_no_gpu_result_removes_gpu_capability(tmp_path, gpu_eligible):
    from udcs_agent.app import EXIT_OK

    with FakeController() as controller, EnrolledAgent(tmp_path, controller) as agent:
        assert wait_for(lambda: _offers_gpu(controller) is True)
        assert controller.inventories == [1] and _consistent(controller)
        gpu_eligible.mode = "nogpu"  # 2: NVML itself now reports no GPU (a real answer)
        assert wait_for(lambda: controller.inventories[-1] == 0), "no-GPU result not uploaded"
        assert wait_for(lambda: _offers_gpu(controller) is False), "GPU work still offered"
        assert _consistent(controller)
    assert agent.result["code"] == EXIT_OK


def test_transient_failure_preserves_gpu_capability(tmp_path, gpu_eligible):
    from udcs_agent.app import EXIT_OK

    with FakeController() as controller, EnrolledAgent(tmp_path, controller) as agent:
        assert wait_for(lambda: _offers_gpu(controller) is True)
        gpu_eligible.mode = "fail"  # 3: the child crashes / times out at later refreshes
        failed_from, syncs_from = gpu_eligible.calls, len(controller.sync_kinds)
        assert wait_for(lambda: gpu_eligible.calls >= failed_from + 4), "refresh did not run"
        assert wait_for(lambda: len(controller.sync_kinds) >= syncs_from + 4)
        assert controller.inventories == [1]  # no 0-GPU inventory was ever uploaded
        assert all("gpu" in kinds for kinds in controller.sync_kinds[syncs_from:])
        assert _consistent(controller)
    assert agent.result["code"] == EXIT_OK


# -- the enrolled service in its own process: NVML never loads --------------------------------

_PROOF = r"""
import ctypes, json, sys, tempfile, time
from pathlib import Path
sys.path.insert(0, {here!r})
from fake_controller import EnrolledAgent, FakeController, wait_for
from udcs_agent import runner
runner.clamp_interval = lambda _s: 0.2
with tempfile.TemporaryDirectory() as tmp:
    with FakeController() as controller, EnrolledAgent(Path(tmp), controller):
        ok = wait_for(lambda: len(controller.heartbeats) >= 5 and controller.inventories, 60)
        k32 = ctypes.WinDLL("kernel32")
        k32.GetModuleHandleW.restype = ctypes.c_void_p
        result = {{
            "cycle": ok,
            "inventories": controller.inventories,
            "errors": controller.inventory_errors,
            "pynvml_imported": "pynvml" in sys.modules,
            "nvml_dll_loaded": bool(k32.GetModuleHandleW("nvml.dll")),
        }}
print("RESULT " + json.dumps(result), flush=True)
"""


def test_enrolled_service_process_never_imports_pynvml_or_loads_nvml(tmp_path):
    # A fresh process, the REAL child probe, the real controller link: after a full
    # inventory + heartbeat cycle, this process has neither pynvml nor nvml.dll.
    script = tmp_path / "proof.py"
    script.write_text(_PROOF.format(here=str(_HERE)), encoding="utf-8")
    env = {k: v for k, v in os.environ.items() if k.upper() != "PYTHONPATH"}
    r = subprocess.run(  # noqa: S603 -- this interpreter, a script we just wrote
        [sys.executable, "-B", str(script)], capture_output=True, text=True, timeout=180, env=env
    )
    line = next((x for x in r.stdout.splitlines() if x.startswith("RESULT ")), None)
    assert line, f"no result (exit {r.returncode}): {r.stderr[-800:]}"
    result = json.loads(line[len("RESULT ") :])
    assert result["cycle"], result
    assert result["pynvml_imported"] is False
    assert result["nvml_dll_loaded"] is False
    # The real child answered (GPUs on an NVIDIA machine, an NVML verdict elsewhere).
    assert result["inventories"], result


# -- Nvml itself (the CLI and the child still use it) -----------------------------------------


def test_real_telemetry_collector_starts_nvml_on_first_use(tmp_path, fake_pynvml):
    # When telemetry is the first NVML user (the CLI's discover), it starts NVML.
    from udcs_agent.monitoring.telemetry import TelemetryCollector

    module, _state, calls = _controllable(fake_pynvml)
    nvml = Nvml(loader=lambda: module)
    collector = TelemetryCollector(nvml, tmp_path)
    assert calls["init"] == 0
    first = collector.collect()
    assert calls["init"] == 1 and calls["initiators"] == ["gpu_telemetry"]
    assert len(first.gpus) == 1
    for _ in range(5):
        assert len(collector.collect().gpus) == 1
    assert calls["init"] == 1
    nvml.shutdown()
    nvml.shutdown()
    assert calls["shutdown"] == 1


def test_service_telemetry_collector_without_nvml_reports_no_gpu_entries(tmp_path):
    from udcs_agent.monitoring.telemetry import TelemetryCollector

    assert TelemetryCollector(None, tmp_path).collect().gpus == []


def test_shutdown_is_not_blocked_by_a_hung_nvml_start(fake_pynvml):
    module, _state, calls = _controllable(fake_pynvml)
    release = threading.Event()
    started = threading.Event()
    hung_init = module.nvmlInit

    def hanging():
        started.set()
        release.wait(10)  # a driver stuck inside nvmlInit
        hung_init()

    module.nvmlInit = hanging
    nvml = Nvml(loader=lambda: module)
    starter = threading.Thread(target=nvml.ensure_started)
    starter.start()
    assert started.wait(5)
    t0 = time.monotonic()
    nvml.shutdown(timeout=0.5)  # the agent's stop path
    assert time.monotonic() - t0 < 2.0, "shutdown waited for the hung nvmlInit"
    assert calls["shutdown"] == 0
    release.set()
    starter.join(5)
    assert nvml.available  # the late start completed; a later shutdown releases it
    nvml.shutdown()
    assert calls["shutdown"] == 1
