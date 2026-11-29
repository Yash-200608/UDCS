"""I-2 fix 2: GPU inventory from a short-lived child process (discovery/gpu_child.py).

Real subprocesses (this test interpreter with `-I -B -c ...`) exercise the parent side:
success, non-zero exit, timeout, oversize and malformed output, and the interpreter
checks. child_main() runs against the fake pynvml. One test runs the real child.
"""

from __future__ import annotations

import io
import json
import sys
import time

import pytest

from udcs_agent.discovery import collect_inventory, gpu_child
from udcs_agent.discovery.gpu_child import ChildGpuInventory, GpuProbeResult, parse_output
from udcs_agent.discovery.nvidia import Nvml
from udcs_shared.hardware import GpuInfo

PY = sys.executable  # absolute

GPU = {
    "index": 0,
    "vendor": "nvidia",
    "name": "GeForce GT 730",
    "uuid": "GPU-90259302",
    "pci_bus_id": "00000000:01:00.0",
    "memory_total_bytes": 2 * 2**30,
    "compute_capability": "3.5",
    "driver_version": "456.71",
    "cuda_driver_version": "11.1",
}


def _child(code: str) -> list[str]:
    return [PY, "-I", "-B", "-c", code]


def _emit(payload) -> list[str]:
    return _child(f"import sys; sys.stdout.write({json.dumps(json.dumps(payload))})")


# -- parent side: real subprocesses ----------------------------------------------------------


def test_probe_success_returns_validated_gpus():
    result = gpu_child.probe_gpus(argv=_emit({"gpus": [GPU], "error": None}))
    assert result.ok and result.error is None
    assert result.gpus == (GpuInfo.model_validate(GPU),)


def test_probe_success_with_nvml_verdict_is_authoritative():
    # NVML itself said "no driver": a valid answer, not a failed probe.
    result = gpu_child.probe_gpus(
        argv=_emit({"gpus": [], "error": "NVML unavailable: Driver Not Loaded"})
    )
    assert result.ok and result.gpus == () and "Driver Not Loaded" in result.error


def test_probe_nonzero_exit_is_a_failure():
    result = gpu_child.probe_gpus(argv=_child("import sys; sys.exit(3)"))
    assert not result.ok and "exited with code 3" in result.error


def test_probe_crash_is_a_failure():
    result = gpu_child.probe_gpus(argv=_child("raise RuntimeError('boom')"))
    assert not result.ok and "exited with code 1" in result.error


def test_probe_timeout_kills_the_child():
    t0 = time.monotonic()
    result = gpu_child.probe_gpus(argv=_child("import time; time.sleep(30)"), timeout=1.0)
    assert not result.ok and "timed out" in result.error
    assert time.monotonic() - t0 < 10


def test_probe_oversize_output_is_bounded_and_rejected():
    t0 = time.monotonic()
    code = "import sys\nwhile True: sys.stdout.write('x' * 65536)"
    result = gpu_child.probe_gpus(argv=_child(code), timeout=10.0)
    assert not result.ok and "size limit" in result.error
    assert time.monotonic() - t0 < 5  # killed at the limit, not at the timeout


@pytest.mark.parametrize(
    "code",
    [
        "print('not json')",
        "import sys; sys.stdout.write('[1, 2]')",
        "import sys; sys.stdout.write('')",
    ],
)
def test_probe_malformed_output_is_a_failure(code):
    result = gpu_child.probe_gpus(argv=_child(code))
    assert not result.ok


def test_probe_refuses_a_relative_or_missing_interpreter():
    assert not gpu_child.probe_gpus(argv=["python", "-c", "pass"]).ok
    assert not gpu_child.probe_gpus(python=str(PY) + ".missing").ok


def test_probe_argv_is_isolated_and_absolute():
    argv = gpu_child._argv(PY)
    assert argv[0] == PY and argv[1:3] == ["-I", "-B"] and argv[3] == "-c"
    assert "child_main" in argv[4]


def test_child_environment_is_an_allowlist(monkeypatch):
    monkeypatch.setenv("UDCS_SECRET_TEST_VALUE", "do-not-pass")
    env = gpu_child._child_env()
    assert "UDCS_SECRET_TEST_VALUE" not in env
    assert {k.upper() for k in env} <= set(gpu_child._CHILD_ENV)


# -- strict validation -----------------------------------------------------------------------


@pytest.mark.parametrize(
    "raw",
    [
        b"\xff\xfe",  # not UTF-8
        b'{"gpus": []}',  # missing key
        b'{"gpus": [], "error": null, "extra": 1}',  # unexpected key
        b'{"gpus": {}, "error": null}',  # wrong type
        b'{"gpus": [], "error": 7}',
        json.dumps({"gpus": [dict(GPU, compute_capability="banana")], "error": None}).encode(),
        json.dumps({"gpus": [dict(GPU, surprise=True)], "error": None}).encode(),
        json.dumps({"gpus": [GPU] * 33, "error": None}).encode(),  # too many
        json.dumps({"gpus": [], "error": "e" * 513}).encode(),
    ],
)
def test_parse_output_rejects_anything_unexpected(raw):
    assert parse_output(raw).ok is False


# -- child side ------------------------------------------------------------------------------


def test_child_main_prints_exactly_one_inventory_document(monkeypatch, fake_pynvml):
    monkeypatch.setitem(sys.modules, "pynvml", fake_pynvml())
    out = io.StringIO()
    monkeypatch.setattr(sys, "stdout", out)
    assert gpu_child.child_main() == 0
    result = parse_output(out.getvalue().encode())
    assert result.ok and [g.name for g in result.gpus] == ["GeForce GT 730"]
    # Same records as the in-process path (CLI) produces: the contract is unchanged.
    in_process = Nvml(loader=lambda: fake_pynvml())
    in_process.ensure_started()
    assert list(result.gpus) == in_process.gpu_inventory()


def test_child_main_reports_nvml_unavailable(monkeypatch, fake_pynvml):
    monkeypatch.setitem(sys.modules, "pynvml", fake_pynvml(init_fails=True))
    out = io.StringIO()
    monkeypatch.setattr(sys, "stdout", out)
    gpu_child.child_main()
    result = parse_output(out.getvalue().encode())
    assert result.ok and result.gpus == () and "Driver Not Loaded" in result.error


def test_real_child_probe_answers_on_this_machine():
    # The real child, real pynvml: with or without an NVIDIA driver it must answer validly.
    result = gpu_child.probe_gpus()
    assert result.ok, result.error


# -- last known-good -------------------------------------------------------------------------


class _Probes:
    def __init__(self, *results: GpuProbeResult) -> None:
        self.results, self.calls = list(results), 0

    def __call__(self) -> GpuProbeResult:
        self.calls += 1
        return self.results.pop(0)


GOOD = GpuProbeResult(ok=True, gpus=(GpuInfo.model_validate(GPU),))
FAILED = GpuProbeResult(ok=False, error="GPU probe timed out after 15 s")


def test_success_is_cached_briefly_then_refreshed():
    clock = [0.0]
    probes = _Probes(GOOD, GOOD)
    source = ChildGpuInventory(probes, cache_seconds=60, clock=lambda: clock[0])
    assert len(source()[0]) == 1 and len(source()[0]) == 1
    assert probes.calls == 1  # link setup + runner start share one child
    clock[0] = 61
    source()
    assert probes.calls == 2


def test_failed_refresh_keeps_the_last_known_good_inventory():
    clock = [0.0]
    probes = _Probes(GOOD, FAILED, FAILED, GOOD)
    source = ChildGpuInventory(probes, cache_seconds=0, clock=lambda: clock[0])
    first = source()
    for _ in range(2):
        clock[0] += 1
        assert source() == first  # never "zero GPUs" because a probe failed
    assert source.consecutive_failures == 2
    clock[0] += 1
    assert source() == first and source.consecutive_failures == 0


def test_failure_before_any_success_is_explicit_not_a_silent_zero():
    source = ChildGpuInventory(_Probes(FAILED, GOOD), cache_seconds=0)
    gpus, error = source()
    assert gpus == [] and error == FAILED.error  # reported as a failed probe
    gpus, error = source()  # not cached: the next refresh tries again
    assert len(gpus) == 1 and error is None


def test_collect_inventory_uses_the_gpu_source_without_nvml(monkeypatch):
    def no_nvml(*_a, **_k):
        raise AssertionError("NVML must not be touched")

    monkeypatch.setattr(Nvml, "ensure_started", no_nvml)
    inventory = collect_inventory(gpu_source=ChildGpuInventory(_Probes(GOOD)))
    assert [g.name for g in inventory.gpus] == ["GeForce GT 730"]
    assert inventory.gpu_discovery_error is None


# -- review fixes D1 / D2 --------------------------------------------------------------------


def test_deeply_nested_output_is_rejected_not_raised():
    # ~60 KB, inside the size limit, but deep enough to make json raise RecursionError.
    raw = b'{"gpus": ' + b"[" * 30000 + b"]" * 30000 + b', "error": null}'
    assert len(raw) <= gpu_child.MAX_OUTPUT_BYTES
    assert parse_output(raw).ok is False


class _UnkillableChild:
    """A child stuck in the driver: wait() never succeeds, kill() has no effect, and its
    stdout blocks forever. Records whether close() was attempted during a blocked read."""

    def __init__(self, *_args, **_kwargs) -> None:
        import threading

        self.release = threading.Event()
        self.reading = threading.Event()
        self.closed_while_reading = False
        child = self

        class _Stdout:
            def read(self, _n):
                child.reading.set()
                child.release.wait(30)
                return b""

            def close(self):
                if child.reading.is_set() and not child.release.is_set():
                    child.closed_while_reading = True

        self.stdout = _Stdout()
        _UnkillableChild.last = self

    def wait(self, timeout=None):
        raise gpu_child.subprocess.TimeoutExpired("child", timeout)

    def kill(self):
        pass


def test_unkillable_child_is_abandoned_within_a_bound(monkeypatch):
    monkeypatch.setattr(gpu_child.subprocess, "Popen", _UnkillableChild)
    monkeypatch.setattr(gpu_child, "KILL_WAIT_SECONDS", 0.2)
    t0 = time.monotonic()
    try:
        result = gpu_child.probe_gpus(argv=[PY, "-c", "pass"], timeout=0.2)
        elapsed = time.monotonic() - t0
        assert not result.ok and "timed out" in result.error
        assert elapsed < 3.0, f"probe blocked for {elapsed:.1f} s"
        # Never closed the pipe under a reader still blocked in read() (that would hang).
        assert _UnkillableChild.last.closed_while_reading is False
    finally:
        _UnkillableChild.last.release.set()


def test_a_probe_that_raises_keeps_the_last_known_good():
    calls = {"n": 0}

    def probe():
        calls["n"] += 1
        if calls["n"] == 1:
            return GOOD
        raise RecursionError("maximum recursion depth exceeded")

    source = ChildGpuInventory(probe, cache_seconds=0)
    first = source()
    assert source() == first  # no exception escapes; known-good kept
    assert source.consecutive_failures == 1


def test_a_probe_that_raises_before_any_success_is_explicit():
    def probe():
        raise RuntimeError("boom")

    gpus, error = ChildGpuInventory(probe, cache_seconds=0)()
    assert gpus == [] and error == "GPU probe raised RuntimeError"
