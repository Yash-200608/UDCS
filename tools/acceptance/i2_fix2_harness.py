"""One enrolled-agent run for the I-2 fix 2 LocalSystem check. Diagnostic only.

    <stage>\\python\\python.exe -I -B i2_fix2_harness.py <stage> <harness_dir> <out.json> <tag>

Runs the staged build's real AgentApp, enrolled against the local fake controller
(fake_controller.py, copied next to this file), for 40 s of heartbeats, then writes ONE
JSON object to <out.json>:

- identity: whether the process runs as LocalSystem (S-1-5-18; any other SID is not
  recorded) and its session id (expected: 0);
- memory: working set / private bytes of this process (agent + in-process fake
  controller, the same arrangement as the interactive enrolled measurement);
- whether pynvml was imported and nvml.dll is loaded in this process;
- what the controller received: inventory GPU counts and errors, heartbeats, PDH usage;
- with a fix 2 build: one direct child probe (GPU names and memory only; no UUIDs or PCI
  ids are recorded), and nvml.dll checked again after it;
- child processes alive after the agent stopped and again after the direct probe, by
  name and whether this process is their parent. Expected: none, apart from this
  process's own conhost.exe, which Windows starts for a console program that has no
  console (a SYSTEM scheduled task); an interactive run inherits a console and has none.

It never touches the installed service, its data directory or its helper pipe: the data
directory is a fresh temporary one and the helper channel is off. Run by
i2_fix2_localsystem_check.ps1 as a one-shot SYSTEM scheduled task.
"""

from __future__ import annotations

import ctypes
import json
import os
import site
import sys
import tempfile
import time
import traceback
from ctypes import wintypes
from pathlib import Path

SAMPLES = 20
SAMPLE_SECONDS = 2.0
READY_TIMEOUT = 90.0


def _identity() -> dict:
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    adv = ctypes.WinDLL("advapi32", use_last_error=True)
    k32.GetCurrentProcess.restype = wintypes.HANDLE
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    k32.LocalFree.argtypes = [ctypes.c_void_p]
    adv.OpenProcessToken.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.HANDLE),
    ]
    adv.GetTokenInformation.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    adv.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]

    session = wintypes.DWORD()
    if not k32.ProcessIdToSessionId(os.getpid(), ctypes.byref(session)):
        raise ctypes.WinError(ctypes.get_last_error())
    token = wintypes.HANDLE()
    if not adv.OpenProcessToken(
        k32.GetCurrentProcess(), 0x0008, ctypes.byref(token)
    ):  # TOKEN_QUERY
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        size = wintypes.DWORD()
        adv.GetTokenInformation(token, 1, None, 0, ctypes.byref(size))  # TokenUser
        buf = ctypes.create_string_buffer(size.value)
        if not adv.GetTokenInformation(token, 1, buf, size, ctypes.byref(size)):
            raise ctypes.WinError(ctypes.get_last_error())
        psid = ctypes.cast(buf, ctypes.POINTER(ctypes.c_void_p))[0]  # TOKEN_USER.User.Sid
        text = ctypes.c_void_p()
        if not adv.ConvertSidToStringSidW(psid, ctypes.byref(text)):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            sid = ctypes.wstring_at(text.value)
        finally:
            k32.LocalFree(text)
    finally:
        k32.CloseHandle(token)
    system = sid == "S-1-5-18"
    # An account SID identifies the machine and user: record only the well-known one.
    return {"local_system": system, "sid": sid if system else None, "session_id": session.value}


def _children(me) -> list[dict]:
    """Live descendants by name (no pids: they are meaningless once the run is over)."""
    import psutil

    found = []
    for child in me.children(recursive=True):
        try:
            found.append({"name": child.name(), "parent_is_self": child.ppid() == me.pid})
        except psutil.NoSuchProcess:
            continue  # exited while listing: not left over
    return found


def _nvml_loaded() -> bool:
    k32 = ctypes.WinDLL("kernel32")
    k32.GetModuleHandleW.restype = ctypes.c_void_p
    return bool(k32.GetModuleHandleW("nvml.dll"))


def _run(stage: Path, harness_dir: str, tag: str) -> dict:
    site.addsitedir(str(stage / "site"))
    sys.path.insert(0, harness_dir)
    import psutil
    from fake_controller import EnrolledAgent, FakeController, wait_for

    me = psutil.Process()
    out: dict = {"tag": tag, "identity": _identity()}
    samples: list[tuple[float, float]] = []
    with tempfile.TemporaryDirectory(prefix="udcs-i2check-") as tmp:
        with FakeController() as controller, EnrolledAgent(Path(tmp), controller):
            started = time.monotonic()
            ready = wait_for(
                lambda: controller.inventories and controller.heartbeats, READY_TIMEOUT
            )
            out["ready_seconds"] = round(time.monotonic() - started, 1) if ready else None
            for _ in range(SAMPLES):
                time.sleep(SAMPLE_SECONDS)
                m = me.memory_info()
                samples.append((m.rss / 2**20, m.private / 2**20))
            out["pynvml_imported"] = "pynvml" in sys.modules
            out["nvml_dll_loaded"] = _nvml_loaded()
            out["inventories"] = list(controller.inventories)
            out["inventory_errors"] = list(controller.inventory_errors)
            out["heartbeats"] = len(controller.heartbeats)
            out["usage_gpus"] = [u for u in controller.usage_gpus if u is not None][-3:]
            out["unknown_requests"] = list(controller.unknown)
            out["handles"] = me.num_handles()
            out["threads"] = me.num_threads()
        out["children_after_stop"] = _children(me)

    out["ws_mib_min_max"] = [
        round(min(s[0] for s in samples), 1),
        round(max(s[0] for s in samples), 1),
    ]
    out["private_mib_min_max"] = [
        round(min(s[1] for s in samples), 1),
        round(max(s[1] for s in samples), 1),
    ]

    try:
        from udcs_agent.discovery.gpu_child import probe_gpus
    except ImportError:
        out["direct_probe"] = None  # a fix 1 build: no child probe
    else:
        t0 = time.monotonic()
        result = probe_gpus()
        out["direct_probe"] = {
            "ok": result.ok,
            "error": result.error,
            "seconds": round(time.monotonic() - t0, 2),
            "gpus": [
                {"name": g.name, "memory_total_bytes": g.memory_total_bytes} for g in result.gpus
            ],
        }
        out["nvml_dll_loaded_after_probe"] = _nvml_loaded()
        out["pynvml_imported_after_probe"] = "pynvml" in sys.modules
        out["children_after_probe"] = _children(me)
    return out


def main() -> int:
    stage, harness_dir, out_path, tag = (
        Path(sys.argv[1]),
        sys.argv[2],
        Path(sys.argv[3]),
        sys.argv[4],
    )
    try:
        out = _run(stage, harness_dir, tag)
    except Exception:  # noqa: BLE001 -- recorded, not swallowed: the wrapper fails the run on "error"
        out = {"tag": tag, "error": traceback.format_exc(limit=8)[-2000:]}
    partial = out_path.with_suffix(".partial")
    partial.write_text(json.dumps(out), encoding="utf-8")
    os.replace(partial, out_path)  # the wrapper waits for out_path: never a half-written file
    return 0


if __name__ == "__main__":
    code = main()
    sys.stdout.flush()
    os._exit(code)  # do not wait on daemon threads of the stopped agent
