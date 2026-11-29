"""tools/acceptance/overhead.ps1 (I-2 fix 4): the B6 overhead measurement and its gates.

The functions run in Windows PowerShell 5.1, as the acceptance scripts do. Measurements
are taken of child processes this test starts, so no elevation is needed and nothing on
the machine is changed. The elevated standalone check is only tested for its refusal.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="Windows PowerShell script")

ROOT = Path(__file__).resolve().parents[1]
OVERHEAD = ROOT / "tools" / "acceptance" / "overhead.ps1"
STANDALONE = ROOT / "tools" / "acceptance" / "service_overhead_check.ps1"
SYSTEM32 = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
POWERSHELL = SYSTEM32 / "WindowsPowerShell" / "v1.0" / "powershell.exe"


def _ps(command: str, timeout: int = 120) -> subprocess.CompletedProcess:
    # As a script file: powershell.exe -Command mangles embedded double quotes.
    with tempfile.TemporaryDirectory() as tmp:
        script = Path(tmp) / "run.ps1"
        script.write_text(command, encoding="utf-8-sig")  # 5.1 reads BOM-less files as ANSI
        argv = [str(POWERSHELL), "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script)]
        return subprocess.run(argv, capture_output=True, text=True, timeout=timeout)  # noqa: S603


def _elevated() -> bool:
    import ctypes

    return bool(ctypes.windll.shell32.IsUserAnAdmin())


def _ps_json(body: str, timeout: int = 120):
    r = _ps(f". '{OVERHEAD}'; {body} | ConvertTo-Json -Depth 8 -Compress", timeout)
    assert r.returncode == 0, r.stderr[-1500:]
    # A non-terminating PowerShell error (e.g. a getter's access denied) still exits 0.
    assert not r.stderr.strip(), r.stderr[-1500:]
    return json.loads(r.stdout)


def _budget(**overrides) -> dict:
    m = {
        "working_set_mib": {"min": 50, "median": 55, "p95": 60, "max": 80.0},
        "cpu_percent_one_core": 0.5,
        "listening": {"tcp": 0, "udp": 0},
        "configuration": {"modules_readable": True},
        "error": None,
    }
    m.update(overrides)
    literal = json.dumps(m).replace("'", "''")
    return _ps_json(f"Test-OverheadBudget ('{literal}' | ConvertFrom-Json)")


# -- gates (B6) --------------------------------------------------------------------------------


def test_budget_passes_at_exactly_the_limits():
    verdict = _budget()
    assert verdict["pass"] is True, verdict
    assert verdict["budget"] == {
        "max_working_set_mib": 80,
        "max_cpu_percent_one_core": 0.5,
        "max_listening": 0,
    }


@pytest.mark.parametrize(
    ("override", "reason"),
    [
        ({"working_set_mib": {"min": 50, "median": 55, "p95": 60, "max": 80.1}}, "working set max"),
        # 0.6% of one core: the old gate (0.5 x logical processors) passed this on any PC
        ({"cpu_percent_one_core": 0.6}, "of one core"),
        ({"listening": {"tcp": 1, "udp": 0}}, "listening"),
        ({"listening": {"tcp": 0, "udp": 1}}, "listening"),
        ({"configuration": {"modules_readable": False}}, "configuration unknown"),
        ({"error": "the process exited during the measurement window"}, "exited"),
        ({"working_set_mib": None}, "no samples"),
        ({"cpu_percent_one_core": None}, "no CPU reading"),
    ],
)
def test_budget_fails_with_a_reason(override, reason):
    verdict = _budget(**override)
    assert verdict["pass"] is False
    assert any(reason in f for f in verdict["failures"]), verdict


def test_sleep_is_computed_in_seconds_not_rounded_to_whole_seconds():
    # [math]::Min([int]2, 0.36) is 0 in PowerShell (Int32 overload): the last half second
    # of a window became a busy loop (203 samples in 300 s at a 2 s interval).
    out = _ps_json(
        "[ordered]@{ a = Get-SleepMilliseconds 2 0.36; b = Get-SleepMilliseconds 2 0.6;"
        " c = Get-SleepMilliseconds 2 250; d = Get-SleepMilliseconds 2 0.01;"
        " e = Get-SleepMilliseconds 2 -1; f = Get-SleepMilliseconds 1 1.5 }"
    )
    assert out == {"a": 360, "b": 600, "c": 2000, "d": 100, "e": 100, "f": 1000}


def test_median_and_nearest_rank_percentile():
    out = _ps_json(
        "[ordered]@{ even = Get-Median @(4, 1, 3, 2); odd = Get-Median @(5, 1, 3);"
        " p95_20 = Get-Percentile (1..20) 95; p95_100 = Get-Percentile (1..100) 95;"
        " p95_1 = Get-Percentile @(7) 95; band = Get-Band @(3, 1, 2) }"
    )
    assert out["even"] == 2.5 and out["odd"] == 3
    assert out["p95_20"] == 19 and out["p95_100"] == 95 and out["p95_1"] == 7
    assert out["band"] == {"min": 1, "median": 2, "p95": 3, "max": 3}


# -- real measurements of child processes -------------------------------------------------------

_CHILD = r"""
import ctypes, socket, sys, time
mode = sys.argv[1]
nvml = False
listener = None
if mode == "busy":
    try:
        ctypes.WinDLL("nvml.dll")
        nvml = True
    except OSError:
        pass
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen()
print(f"READY {int(nvml)}", flush=True)
time.sleep(float(sys.argv[2]))
"""


def _start(tmp_path: Path, mode: str, lifetime: float) -> tuple[subprocess.Popen, bool]:
    script = tmp_path / "child.py"
    script.write_text(_CHILD, encoding="utf-8")
    # The base interpreter: a venv's python.exe is a launcher that runs the real interpreter
    # as ITS child, so the measured pid would not be the process holding the socket / DLL.
    base = getattr(sys, "_base_executable", None) or sys.executable
    child = subprocess.Popen(  # noqa: S603 -- the base interpreter, a script we just wrote
        [base, "-I", "-B", str(script), mode, str(lifetime)],
        stdout=subprocess.PIPE,
        text=True,
    )
    line = child.stdout.readline().split()
    assert line and line[0] == "READY", line
    return child, line[1] == "1"


def _agent_dirs(tmp_path: Path) -> tuple[Path, Path, str]:
    data = tmp_path / "data"
    (data / "diagnostics").mkdir(parents=True)
    (data / "node-credential.bin").write_bytes(b"not a real credential")
    (data / "diagnostics" / "gpu-result.json").write_text(
        json.dumps({"arrangements": {"service_process": {"ok": None, "not_run": True}}}),
        encoding="utf-8",
    )
    site = tmp_path / "install" / "site" / "udcs_agent"
    (site / "discovery").mkdir(parents=True)
    (site / "diagnostics").mkdir()
    app = "print('app')\n"
    (site / "app.py").write_text(app, encoding="utf-8", newline="\r\n")  # CRLF on disk
    (site / "discovery" / "gpu_child.py").write_text("", encoding="utf-8")
    (site / "diagnostics" / "gpu_matrix.py").write_text(
        "SERVICE_PROCESS_NOT_RUN = {}\n", encoding="utf-8"
    )
    return data, tmp_path / "install", hashlib.sha256(app.encode()).hexdigest()


def _measure(pid: int, seconds: int, data: Path | None = None, install: Path | None = None):
    extra = ""
    if data is not None:
        extra += f" -DataDir '{data}'"
    if install is not None:
        extra += f" -InstallDir '{install}'"
    m = _ps_json(
        f"$m = Measure-AgentOverhead -ProcessId {pid} -Seconds {seconds} -IntervalSeconds 1{extra};"
        " [ordered]@{ m = $m; v = Test-OverheadBudget $m }",
        timeout=seconds + 60,
    )
    return m["m"], m["v"]


def test_measures_a_busy_process_and_records_its_configuration(tmp_path):
    child, nvml = _start(tmp_path, "busy", 60)
    try:
        data, install, app_sha = _agent_dirs(tmp_path)
        m, verdict = _measure(child.pid, 4, data, install)
    finally:
        child.kill()
        child.wait()
    assert m["error"] is None and m["samples"] >= 4
    # one sample per interval: never more than the window allows, never a busy loop
    assert m["samples"] <= int(m["window_seconds"] / m["interval_seconds"]) + 2
    gaps = m["sample_gap_seconds"]
    assert 0.09 <= gaps["min"] <= gaps["median"] <= gaps["max"]
    assert 0.9 <= gaps["median"] <= 1.2
    ws = m["working_set_mib"]
    assert 0 < ws["min"] <= ws["median"] <= ws["p95"] <= ws["max"]
    assert m["private_mib"]["max"] > 0 and m["threads_median"] >= 1
    assert 0 <= m["cpu_percent_one_core"] < 50
    assert m["listening"]["tcp"] == 1
    c = m["configuration"]
    assert c["modules_readable"] is True
    assert c["nvml_loaded"] is nvml  # positive control where nvml.dll exists
    assert c["nvcuda_loaded"] is False
    assert c["enrolled"] is True and c["e1_result_present"] is True
    assert c["e1_service_process_not_run"] is True
    assert c["uptime_seconds"] >= 0
    assert c["build"] == {
        "app_py_sha256": app_sha,  # CRLF normalised to LF, like the committed file
        "gpu_child_present": True,
        "e1_in_process_cuda_removed": True,
    }
    assert verdict["pass"] is False
    assert any("listening" in f for f in verdict["failures"]), verdict


def test_an_idle_process_passes_and_a_local_only_node_reads_as_not_enrolled(tmp_path):
    child, _ = _start(tmp_path, "idle", 60)
    try:
        data = tmp_path / "empty"
        data.mkdir()
        m, verdict = _measure(child.pid, 4, data)
    finally:
        child.kill()
        child.wait()
    c = m["configuration"]
    assert c["nvml_loaded"] is False and c["nvcuda_loaded"] is False
    assert c["enrolled"] is False and c["e1_result_present"] is False
    assert c["e1_service_process_not_run"] is None and c["build"] is None
    assert m["listening"] == {"tcp": 0, "udp": 0}
    assert verdict["pass"] is True, verdict


def test_a_process_that_exits_mid_window_is_an_invalid_measurement(tmp_path):
    child, _ = _start(tmp_path, "idle", 1.5)
    try:
        m, verdict = _measure(child.pid, 8)
    finally:
        child.kill()
        child.wait()
    assert m["error"] == "the process exited during the measurement window"
    assert m["window_seconds"] < 8
    assert verdict["pass"] is False


@pytest.mark.skipif(
    sys.platform == "win32" and _elevated(), reason="elevated: CPU time is readable"
)
def test_unreadable_cpu_time_is_an_error_not_zero_percent():
    # Another account's process (winlogon runs as SYSTEM): unelevated, its CPU time raises
    # access denied. PowerShell's property read turned that into $null, recorded as 0%.
    r = _ps("(Get-Process -Name winlogon | Select-Object -First 1).Id")
    assert r.returncode == 0 and r.stdout.strip(), r.stderr
    m, verdict = _measure(int(r.stdout.strip()), 3)
    assert m["samples"] >= 3  # exit state also unreadable: it must not end the window
    assert m["cpu_percent_one_core"] is None
    assert "CPU time is not readable" in (m["error"] or "")
    assert verdict["pass"] is False


# -- the standalone check ------------------------------------------------------------------------


@pytest.mark.skipif(sys.platform == "win32" and _elevated(), reason="elevated: it would measure")
def test_standalone_check_refuses_without_elevation_and_records_nothing():
    evidence = ROOT / "docs" / "acceptance" / "data" / "machines"
    before = sorted(p.name for p in evidence.rglob("service-overhead*.json"))
    r = subprocess.run(  # noqa: S603 -- fixed executable and script
        [str(POWERSHELL), "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(STANDALONE)],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert r.returncode != 0
    assert "elevated" in (r.stdout + r.stderr)
    assert sorted(p.name for p in evidence.rglob("service-overhead*.json")) == before
