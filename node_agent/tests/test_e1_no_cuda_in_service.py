"""I-2 fix 3: experiment E1 never runs CUDA in the service process.

A CUDA context in the service keeps the driver's CUDA libraries loaded for the rest of
the process's life (+21 MiB measured on the acceptance PC). E1 now records the
service_process arrangement as not run and tests CUDA only in its child workers. One
test runs the real AgentApp in its own process, requests E1 the way IT does (a file in
the data directory), and proves that process never loads nvcuda.dll; the same process
then calls the in-process probe once as a positive control for the DLL check.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys

import pytest

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="E1 is Windows-only")


def test_run_matrix_records_service_process_as_not_run(tmp_path, monkeypatch):
    from udcs_agent.diagnostics import gpu_matrix, gpu_probe
    from udcs_agent.winplat import jobs, launch, sessions

    def forbidden():
        raise AssertionError("gpu_probe.probe() must never run in the service process")

    class FakeProcess:
        def wait(self, _timeout):
            (tmp_path / "work" / "child.json").write_text('{"ok": true}', encoding="utf-8")
            return 0

        def close(self):
            pass

    class FakeJob:
        def close(self):
            pass

    launched = []
    monkeypatch.setattr(gpu_probe, "probe", forbidden)
    monkeypatch.setattr(jobs, "JobObject", FakeJob)
    monkeypatch.setattr(
        launch, "launch_in_job", lambda argv, _job, cwd: launched.append(argv) or FakeProcess()
    )
    monkeypatch.setattr(sessions, "list_sessions", lambda: [])

    report = gpu_matrix.run_matrix(tmp_path / "work")
    arrangements = report["arrangements"]
    assert arrangements["service_process"] == gpu_matrix.SERVICE_PROCESS_NOT_RUN
    assert arrangements["service_process"]["ok"] is None  # not a pass, not a failure
    assert arrangements["service_child_worker"] == {"ok": True, "exit_code": 0}
    assert len(launched) == 1  # the child worker is still launched
    # the returned dict is a copy: a caller cannot mutate the module constant
    arrangements["service_process"]["ok"] = False
    assert gpu_matrix.SERVICE_PROCESS_NOT_RUN["ok"] is None


_PROOF = r"""
import ctypes, json, sys, tempfile, threading, time
from pathlib import Path
from udcs_agent.winplat import sessions
sessions.list_sessions = lambda: []  # session workers need SeTcbPrivilege (SYSTEM only)
from udcs_agent.app import AgentApp

def loaded(name):
    k32 = ctypes.WinDLL("kernel32")
    k32.GetModuleHandleW.restype = ctypes.c_void_p
    return bool(k32.GetModuleHandleW(name))

with tempfile.TemporaryDirectory() as tmp:
    data = Path(tmp)
    (data / "diagnostics").mkdir()
    (data / "diagnostics" / "gpu-request").touch()
    stop = threading.Event()
    app = AgentApp(data, stop=stop, require_secure_data_dir=False, helper_channel=False)
    thread = threading.Thread(target=app.run)
    thread.start()
    out = data / "diagnostics" / "gpu-result.json"
    deadline = time.monotonic() + 150
    while not out.exists() and time.monotonic() < deadline:
        time.sleep(0.2)
    time.sleep(0.5)  # the diagnostic thread finishes writing
    report = json.loads(out.read_text(encoding="utf-8")) if out.exists() else None
    result = {
        "report": report,
        "nvcuda_loaded": loaded("nvcuda.dll"),
        "cudadrv_imported": "udcs_agent.workloads.cudadrv" in sys.modules,
    }
    stop.set()
    thread.join(20)
# positive control: the in-process probe does load nvcuda.dll where CUDA works
from udcs_agent.diagnostics.gpu_probe import probe
control = probe()
result["control_ok"] = control.get("ok")
result["control_nvcuda_loaded"] = loaded("nvcuda.dll")
print("RESULT " + json.dumps(result), flush=True)
"""


def test_service_process_never_loads_cuda_when_e1_runs(tmp_path):
    script = tmp_path / "proof.py"
    script.write_text(_PROOF, encoding="utf-8")
    env = {k: v for k, v in os.environ.items() if k.upper() != "PYTHONPATH"}
    r = subprocess.run(  # noqa: S603 -- this interpreter, a script we just wrote
        [sys.executable, "-B", str(script)], capture_output=True, text=True, timeout=240, env=env
    )
    line = next((x for x in r.stdout.splitlines() if x.startswith("RESULT ")), None)
    assert line, f"no result (exit {r.returncode}): {r.stderr[-800:]}"
    result = json.loads(line[len("RESULT ") :])
    report = result["report"]
    assert report is not None, "the agent did not run E1"
    assert report["arrangements"]["service_process"]["not_run"] is True
    child = report["arrangements"]["service_child_worker"]
    assert "exit_code" in child, child  # the child worker ran and reported
    assert result["nvcuda_loaded"] is False
    assert result["cudadrv_imported"] is False
    if child.get("ok"):  # CUDA works on this machine: the control must see the DLL
        assert result["control_ok"] is True
        assert result["control_nvcuda_loaded"] is True, "the nvcuda.dll check is blind"
