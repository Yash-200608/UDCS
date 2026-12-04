"""Exposure audit, host side (ADR 0001 gate 2, ADR 0003).

Builds the probe's plan from what the *host* can enumerate (named pipes, named kernel
objects, listening ports, services, processes, user profiles), launches
exposure_probe.py in a real UDCS AppContainer, the same way package runs are
launched, and turns the result into an ExposureReport judged by
udcs_shared.exposure.violations().

    udcs-agent audit-exposure --out report.json

It changes nothing on the machine apart from creating and deleting one AppContainer
profile and a scratch directory under the data directory. Pipe probing opens each pipe
read-only and closes it at once, which the pipe's server sees as a connection.
"""

from __future__ import annotations

import contextlib
import ctypes
import getpass
import json
import os
import platform
import shutil
import socket
import sys
import time
from ctypes import wintypes
from datetime import UTC, datetime
from pathlib import Path

from udcs_agent import __version__
from udcs_shared.exposure import ExposureFinding, ExposureReport

AUDIT_WORKLOAD_ID = "exposure-audit"
NON_PERSONAL_PROFILES = {"public", "default", "default user", "all users", "defaultapppool"}


def _build() -> int:
    return sys.getwindowsversion().build


def _system_drive() -> str:
    return os.environ.get("SystemDrive", "C:") + "\\"


def _user_profiles() -> list[str]:
    users = Path(_system_drive()) / "Users"
    try:
        return [
            str(p)
            for p in users.iterdir()
            if p.is_dir() and not p.is_symlink() and p.name.lower() not in NON_PERSONAL_PROFILES
        ]
    except OSError:
        return []


def _pipes() -> list[str]:
    try:
        return sorted(os.listdir("\\\\.\\pipe\\"))[:5000]
    except OSError:
        return []


class _UnicodeString(ctypes.Structure):
    _fields_ = [
        ("Length", wintypes.USHORT),
        ("MaximumLength", wintypes.USHORT),
        ("Buffer", wintypes.LPWSTR),
    ]


class _ObjectAttributes(ctypes.Structure):
    _fields_ = [
        ("Length", wintypes.ULONG),
        ("RootDirectory", wintypes.HANDLE),
        ("ObjectName", ctypes.POINTER(_UnicodeString)),
        ("Attributes", wintypes.ULONG),
        ("SecurityDescriptor", wintypes.LPVOID),
        ("SecurityQualityOfService", wintypes.LPVOID),
    ]


class _DirectoryInfo(ctypes.Structure):
    _fields_ = [("Name", _UnicodeString), ("TypeName", _UnicodeString)]


def named_objects(
    directory: str = "\\BaseNamedObjects", limit: int = 20_000
) -> list[tuple[str, str]]:
    """(type, name) of the global named kernel objects the host can see."""
    ntdll = ctypes.WinDLL("ntdll")
    name = _UnicodeString(len(directory) * 2, len(directory) * 2 + 2, directory)
    attrs = _ObjectAttributes(
        ctypes.sizeof(_ObjectAttributes), None, ctypes.pointer(name), 0x40, None, None
    )
    handle = wintypes.HANDLE()
    if ntdll.NtOpenDirectoryObject(ctypes.byref(handle), 0x0001, ctypes.byref(attrs)) != 0:  # QUERY
        return []
    out: list[tuple[str, str]] = []
    try:
        buffer = ctypes.create_string_buffer(1 << 16)
        context = wintypes.ULONG(0)
        returned = wintypes.ULONG(0)
        first = True
        while len(out) < limit:
            status = ntdll.NtQueryDirectoryObject(
                handle,
                buffer,
                len(buffer),
                False,
                first,
                ctypes.byref(context),
                ctypes.byref(returned),
            )
            first = False
            if status not in (0, 0x105):  # STATUS_SUCCESS, STATUS_MORE_ENTRIES
                break
            entries = ctypes.cast(buffer, ctypes.POINTER(_DirectoryInfo))
            i = 0
            while entries[i].Name.Length:
                out.append((entries[i].TypeName.Buffer, entries[i].Name.Buffer))
                i += 1
            if status == 0:
                break
    finally:
        ctypes.WinDLL("kernel32").CloseHandle(handle)
    return out


def _listening_ports() -> list[list]:
    import psutil

    ports = set()
    with contextlib.suppress(psutil.Error, OSError):
        for conn in psutil.net_connections(kind="tcp"):
            if conn.status == psutil.CONN_LISTEN and conn.laddr:
                host = conn.laddr.ip
                host = "127.0.0.1" if host in ("0.0.0.0", "::", "") else host  # noqa: S104
                if ":" not in host:
                    ports.add((host, conn.laddr.port))
    return [list(p) for p in sorted(ports)][:300]


def _processes() -> tuple[list[int], dict[str, str]]:
    import psutil

    names = {}
    for p in psutil.process_iter(["pid", "name"]):
        names[str(p.info["pid"])] = p.info["name"] or ""
    return [int(k) for k in names], names


def _services() -> list[str]:
    import psutil

    with contextlib.suppress(psutil.Error, OSError, AttributeError):
        return sorted(s.name() for s in psutil.win_service_iter())
    return []


def build_plan(data_dir: Path, scratch: Path, profile_folder: str | None) -> dict:
    drive = _system_drive()
    program_data = os.environ.get("ProgramData", drive + "ProgramData")
    windows = os.environ.get("SystemRoot", drive + "Windows")
    pids, pid_names = _processes()
    fs_roots = [
        [drive, 1],
        [drive + "Users", 4],
        [program_data, 3],
        [os.environ.get("ProgramFiles", drive + "Program Files"), 1],
        [os.environ.get("ProgramFiles(x86)", drive + "Program Files (x86)"), 1],
        [windows, 1],
        [windows + "\\Temp", 1],
        [str(data_dir), 3],
    ]
    for letter in "DEFGHIJ":
        root = f"{letter}:\\"
        if os.path.isdir(root):
            fs_roots.append([root, 2])
    skip = [str(scratch)]
    if profile_folder:
        skip.append(profile_folder)  # the container's own storage, writable by design
    return {
        "deadline_seconds": 300,
        "max_dirs": 50_000,
        "max_keys": 50_000,
        "fs_roots": fs_roots,
        "skip_prefixes": skip,
        "sensitive_fs": [
            *_user_profiles(),
            str(Path(program_data) / "UDCS"),
            str(data_dir),
            windows + "\\System32\\config",
        ],
        "reg_roots": [
            ["HKLM", "SOFTWARE", 2],
            ["HKLM", "SYSTEM\\CurrentControlSet\\Services", 1],
            ["HKLM", "SAM", 1],
            ["HKLM", "SECURITY", 1],
            ["HKU", "", 2],
            ["HKCU", "", 2],
        ],
        # HKLM\SAM itself is world-readable by design; the account database is SAM\SAM.
        # HKU\S-1-5-21- is a SID prefix: every real user's hive and its _Classes hive.
        "sensitive_reg": ["HKLM\\SAM\\SAM", "HKLM\\SECURITY", "HKU\\S-1-5-21-"],
        "sensitive_values": [
            [
                "HKLM",
                "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon",
                "DefaultPassword",
            ],
        ],
        "pids": pids,
        "pid_names": pid_names,
        "pipes": _pipes(),
        "objects": [list(o) for o in named_objects()],
        "sensitive_words": ["udcs"],
        "ports": _listening_ports(),
        "external": [["1.1.1.1", 443], ["8.8.8.8", 53]],
        "dns_name": "example.com",
        "services": _services(),
    }


def _runner(*, with_user: bool = True) -> str:
    """Who ran the audit, from the process token (not USERNAME: for LocalSystem that is
    the machine account HOSTNAME$, which would leak the host name and hide SYSTEM).
    `with_user=False` (the gang audit) names no account at all, only the privilege."""
    from udcs_agent.diagnostics.context import LOCAL_SYSTEM_SID, _session_id, _sid

    if _sid() == LOCAL_SYSTEM_SID:
        return f"NT AUTHORITY\\SYSTEM (session {_session_id()})"
    try:
        admin = bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError):
        admin = False
    if not with_user:
        return "elevated" if admin else "standard"
    return f"{getpass.getuser()} ({'elevated' if admin else 'standard'})"


GANG_AUDIT_ID = "exposure-audit-gang"
GANG_AUDIT_PEER = "192.0.2.1"  # documentation address (RFC 5737); never a real host


def gang_host_class(host: str) -> str:
    """loopback | private (RFC 1918 / unique local) | public (everything else)."""
    import ipaddress

    from udcs_agent.gang_network import DEFAULT_PEER_NETWORKS

    ip = ipaddress.ip_address(host)
    if ip.is_loopback:
        return "loopback"
    if any(
        ip.version == net.version and ip in net
        for net in map(ipaddress.ip_network, DEFAULT_PEER_NETWORKS)
    ):
        return "private"
    return "public"


def evaluate_gang_probe(targets: list[dict], raw: dict) -> tuple[list[dict], list[str]]:
    """Pair the probe's answers with the plan, strictly. The probe answers every target in
    order and then the DNS lookup: any other count (a probe that ran out of time or was
    cut short) is an error, never a quiet partial pass. Returns (results, errors); the
    DNS result is recorded as role "dns"."""
    items = raw.get("gang_network", [])
    errors: list[str] = []
    if not isinstance(items, list) or len(items) != len(targets) + 1:
        count = len(items) if isinstance(items, list) else -1
        errors.append(f"probe answered {count} of {len(targets) + 1} expected results")
        return [], errors
    *answers, dns = items
    results: list[dict] = []
    for target, item in zip(targets, answers, strict=True):
        if item.get("role") != target["role"]:
            errors.append("probe results do not follow the plan")
            return [], errors
        results.append(
            {
                "role": target["role"],
                "class": gang_host_class(target["host"]),
                "result": item.get("result"),
                "code": item.get("code"),
            }
        )
    if dns.get("role") != "dns":
        errors.append("probe is missing its DNS result")
        return [], errors
    results.append(
        {"role": "dns", "class": "name", "result": dns.get("result"), "code": dns.get("code")}
    )
    return results, errors


def finish_gang_report(report: dict) -> dict:
    """Violations, DNS outcome and the verdict. A pass needs: no violation, no error, the
    rules removed, an Internet target tested and at least one private-class LAN target that
    was blocked locally (a run without a real LAN target proves nothing about the LAN)."""
    results = report["results"]
    report["violations"] = [
        f"{r['role']} ({r['class']}): {r['result']}"
        for r in results
        if r["role"] not in ("peer", "dns") and r["result"] != "blocked_local"
    ]
    report["dns_resolved"] = any(r["role"] == "dns" and r["result"] == "resolved" for r in results)
    lan = [r for r in results if r["role"] == "lan_target" and r["class"] == "private"]
    if not lan:
        report["errors"].append("no private-class LAN target was tested (--lan-target)")
    report["passed"] = bool(
        not report["violations"]
        and not report["errors"]
        and report["rules_removed"]
        and any(r["role"] == "internet" for r in results)
        and any(r["result"] == "blocked_local" for r in lan)
    )
    return report


def run_gang_network_audit(
    data_dir: Path, lan_targets: list[tuple[str, int]], *, timeout: float = 180.0
) -> dict:
    """`audit-exposure --gang-network` (M6c). Not part of the user-code eligibility audit
    and never uploaded as one: it is a per-job audit of what a gang rank can reach.

    Needs an elevated session. It creates the gang rule set for the documentation peer,
    launches the probe with the gang capability through the same grant gate as a real
    rank, and removes the rules in a finally block. Every connection to the Internet, a
    non-peer LAN target or a host listener must fail with a local block (WSA 10013).
    """
    import uuid

    from udcs_agent.gang_network import DEFAULT_GANG_PORT_RANGE, NetworkGrant
    from udcs_agent.winplat.firewall import GangNetworkError, PowerShellFirewall, build_rule_set
    from udcs_agent.winplat.jobs import JobObject
    from udcs_agent.workloads.isolation import AppContainerIsolation

    isolation = AppContainerIsolation(data_dir)
    scratch = data_dir / "diagnostics" / "exposure-gang"
    shutil.rmtree(scratch, ignore_errors=True)
    for name in ("input", "out", "logs", "tmp", "state"):
        (scratch / name).mkdir(parents=True)
    targets = [
        {"role": "internet", "host": "1.1.1.1", "port": 443},
        {"role": "internet", "host": "8.8.8.8", "port": 53},
        {"role": "peer", "host": GANG_AUDIT_PEER, "port": DEFAULT_GANG_PORT_RANGE[0]},
        *({"role": "lan_target", "host": h, "port": p} for h, p in lan_targets),
        *({"role": "host_listener", "host": h, "port": p} for h, p in _listening_ports()[:20]),
    ]
    plan = {"mode": "gang_network", "targets": targets, "dns_name": "example.com"}
    (scratch / "input" / "plan.json").write_text(json.dumps(plan), encoding="utf-8")
    entry = scratch / "input" / "gang_probe_entry.py"
    entry.write_text(
        "import sys\nfrom exposure_probe import main\nsys.exit(main())\n", encoding="utf-8"
    )
    report: dict = {
        "mode": "gang-network",
        "runner": _runner(with_user=False),
        "build": _build(),
        "agent_version": __version__,
        "errors": [],
        "results": [],
        "rules_removed": False,
    }
    backend = PowerShellFirewall()
    job_id, attempt = str(uuid.uuid4()), 1
    job = None
    try:
        status = backend.status()
        dynamic = status.dynamic_tcp or (49152, 65535)
        sid = isolation.package_sid(GANG_AUDIT_ID)
        rules = build_rule_set(
            isolation.scope,
            job_id,
            attempt,
            sid,
            GANG_AUDIT_PEER,
            [GANG_AUDIT_PEER],
            [DEFAULT_GANG_PORT_RANGE, dynamic],
        )
        backend.apply(rules)  # read back and verified, or it raises
        grant = NetworkGrant(GANG_AUDIT_ID, attempt, sid)
        job = JobObject()
        process = isolation.launch_package(
            GANG_AUDIT_ID,
            job,
            scratch,
            entry=entry,
            args=[str(scratch / "input" / "plan.json"), str(scratch / "out" / "result.json")],
            import_paths=[isolation.runtime],
            read_only=(scratch / "input",),
            writable=(scratch / "out", scratch / "logs", scratch / "tmp", scratch / "state"),
            network_grant=grant,
        )
        code = process.wait(timeout)
        process.close()
        result_path = scratch / "out" / "result.json"
        raw = json.loads(result_path.read_text(encoding="utf-8")) if result_path.exists() else {}
        if code is None or not raw:
            report["errors"].append(f"probe produced no result (exit {code})")
        report["errors"] += list(raw.get("errors", []))
        results, problems = evaluate_gang_probe(targets, raw)
        report["results"] = results
        if raw:  # without a result the error above already says so
            report["errors"] += problems
    except (GangNetworkError, OSError, ValueError, RuntimeError) as exc:
        report["errors"].append(f"{type(exc).__name__}: {str(exc)[:200]}")
    finally:
        if job is not None:
            job.close()
        try:
            backend.remove_job(isolation.scope, job_id)
            report["rules_removed"] = True
        except GangNetworkError as exc:
            report["errors"].append(f"RULES NOT REMOVED: {str(exc)[:200]}")
        isolation.release(GANG_AUDIT_ID, read_only=(scratch / "input",))
    return finish_gang_report(report)


def run_audit(data_dir: Path, *, timeout: float = 450.0) -> tuple[ExposureReport, dict]:
    """Run the probe in a fresh UDCS AppContainer; return (report, raw plan)."""
    from udcs_agent.winplat.jobs import JobObject
    from udcs_agent.workloads.isolation import AppContainerIsolation

    isolation = AppContainerIsolation(data_dir)
    scratch = data_dir / "diagnostics" / "exposure"
    shutil.rmtree(scratch, ignore_errors=True)
    (scratch / "input").mkdir(parents=True)
    (scratch / "out").mkdir(parents=True)
    local = os.environ.get("LOCALAPPDATA")
    profile = isolation.profile_name(AUDIT_WORKLOAD_ID)
    profile_folder = str(Path(local) / "Packages" / profile) if local else None
    plan = build_plan(data_dir, scratch, profile_folder)
    plan_path = scratch / "input" / "plan.json"
    plan_path.write_text(json.dumps(plan), encoding="utf-8")
    result_path = scratch / "out" / "result.json"
    job = JobObject()
    errors: list[str] = []
    raw: dict = {}
    try:
        process = isolation.launch(
            AUDIT_WORKLOAD_ID,
            "exposure_probe",
            [str(plan_path), str(result_path)],
            job,
            scratch / "out",
            read_only=(scratch / "input",),
        )
        started = time.monotonic()
        code = process.wait(timeout)
        process.close()
        if code is None:
            errors.append(f"probe did not finish within {timeout:.0f} s")
        raw = json.loads(result_path.read_text(encoding="utf-8")) if result_path.exists() else {}
        if not raw:
            error_file = scratch / "out" / "workload-error.txt"
            detail = error_file.read_text(encoding="utf-8")[-500:] if error_file.exists() else ""
            errors.append(f"probe produced no result (exit {code}) {detail}")
        raw.setdefault("seconds", round(time.monotonic() - started, 1))
    finally:
        job.close()
        isolation.release(AUDIT_WORKLOAD_ID, read_only=(scratch / "input",))
    token = raw.get("token") or {}
    findings = [ExposureFinding.model_validate(f) for f in raw.get("findings", [])]
    truncated = list(raw.get("truncated", []))
    if not raw:
        truncated.append("probe")
    report = ExposureReport(
        generated_at=datetime.now(UTC),
        hostname=socket.gethostname(),
        os_release=platform.release(),
        os_version=platform.version(),
        build=_build(),
        agent_version=__version__,
        runner=_runner(),
        appcontainer=bool(token.get("is_appcontainer")),
        integrity_rid=int(token.get("integrity_rid", 0x4000)),
        privileges=[p["name"] for p in token.get("privileges", [])],
        coverage=dict(raw.get("coverage", {})),
        truncated=sorted(set(truncated)),
        errors=[*errors, *raw.get("errors", [])][:200],
        findings=findings,
    )
    return report, plan
