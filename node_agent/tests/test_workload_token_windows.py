"""The workload token of ADR 0004: SYSTEM and every group outside an allowlist deny-only,
grants naming the agent's service SID.

What these tests cannot show: they do not run as the LocalSystem service. The rules are
tested on fabricated token views, and the real launches use this process's own token with
the same builder, default DACL and read-back. Two grant SIDs are used for them:
- `user`: the current user's SID, which stays enabled, on a private window station like the
  service's (the interactive WinSta0 admits the logon SID, not the user SID: measured, user32
  fails to initialise);
- `logon`: the logon SID, with the user SID deny-only. That is the production shape (the
  owner of the child's files is a SID the child cannot use), but the logon SID is not
  agent-unique, so it is for tests only.
"""

from __future__ import annotations

import ast
import ctypes
import dataclasses
import json
import os
import re
import shutil
import socket
import sys
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="Windows tokens")

if sys.platform == "win32":
    from udcs_agent.winplat import acl
    from udcs_agent.winplat import appcontainer as ac
    from udcs_agent.workloads.isolation import AppContainerIsolation, IsolationUnavailable

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "node_agent" / "src" / "udcs_agent"

SYSTEM, ADMINS = "S-1-5-18", "S-1-5-32-544"
USERS, EVERYONE = "S-1-5-32-545", "S-1-1-0"
SERVICE = "S-1-5-80-1-2-3-4-5"
DOMAIN_GROUP = "S-1-5-21-1-2-3-4242"  # never seen on the measured PC
ON, OFF, DENY = 0x7, 0x0, 0x10
SYSTEM_GROUPS = {  # the groups measured in a LocalSystem service token, and a domain group
    ADMINS: 0xF,
    USERS: ON,
    EVERYONE: ON,
    SERVICE: 0xF,
    "S-1-5-6": ON,
    "S-1-2-1": ON,
    "S-1-5-11": ON,
    "S-1-5-15": ON,
    "S-1-2-0": ON,
    "S-1-5-5-0-1234": 0xC0000007,
    DOMAIN_GROUP: ON,
}


def _system(groups=None):
    merged = {**SYSTEM_GROUPS, **(groups or {})}
    groups = {k: v for k, v in merged.items() if v != "gone"}
    return ac.TokenView(user=SYSTEM, user_deny_only=False, groups=groups)


def _child(user_deny_only=True, groups=None, **other):
    base = {s: ON if s in (USERS, EVERYONE, SERVICE) else DENY for s in SYSTEM_GROUPS}
    merged = {k: v for k, v in {**base, **(groups or {})}.items() if v != "gone"}
    sandbox = {"appcontainer": True, "integrity_rid": 0x1000, "privileges": frozenset({23})}
    view = {"user": SYSTEM, "user_deny_only": user_deny_only, "groups": merged}
    return ac.TokenView(**{**view, **sandbox, **other})


def _identity():
    return ac.service_identity(_system(), lambda: SERVICE)


# -- the rules, on fabricated tokens ----------------------------------------------------------


def test_everything_outside_the_allowlist_is_disabled_by_default():
    disabled = set(ac.sids_to_disable(_system(), _identity()))
    assert disabled == {SYSTEM, *SYSTEM_GROUPS} - {USERS, EVERYONE, SERVICE}
    assert {SYSTEM, ADMINS, DOMAIN_GROUP} <= disabled


@pytest.mark.parametrize(
    ("changes", "resolved", "reason"),
    [
        ({SERVICE: "gone"}, SERVICE, "service SID"),  # sidtype none
        ({SERVICE: DENY}, SERVICE, "service SID"),
        ({SERVICE: OFF}, SERVICE, "service SID"),
        ({USERS: "gone"}, SERVICE, USERS),
        ({EVERYONE: "gone"}, SERVICE, EVERYONE),
        ({EVERYONE: DENY}, SERVICE, EVERYONE),
        ({}, SYSTEM, "not a service SID"),
        ({}, USERS, "not a service SID"),
    ],
)
def test_an_unusable_agent_token_is_refused(changes, resolved, reason):
    with pytest.raises(ac.WorkloadIdentityError, match=re.escape(reason)):
        ac.service_identity(_system(groups=changes), lambda: resolved)


def test_an_unresolvable_service_sid_is_refused(monkeypatch):
    monkeypatch.setattr(ac, "AGENT_SERVICE_ACCOUNT", r"NT SERVICE\UDCS-no-such-service")
    with pytest.raises(ac.WorkloadIdentityError, match="cannot resolve"):
        ac.service_identity(_system())


def test_the_expected_child_token_is_accepted():
    ac.verify_workload_token(_child(), _identity())


@pytest.mark.parametrize(
    "child",
    [
        {"user_deny_only": False},  # SYSTEM still enabled
        {"groups": {ADMINS: ON}},
        {"groups": {ADMINS: "gone"}},  # must be seen deny-only, not merely missing
        {"groups": {DOMAIN_GROUP: ON}},
        {"groups": {DOMAIN_GROUP: OFF}},  # disabled, but the child could enable it
        {"groups": {"S-1-5-21-9-9-9-9": ON}},  # not in the parent's token at all
        {"groups": {USERS: "gone"}},
        {"groups": {EVERYONE: DENY}},
        {"groups": {SERVICE: OFF}},
        {"appcontainer": False},
        {"integrity_rid": 0x2000},
        {"privileges": frozenset({23, 29})},  # SeImpersonatePrivilege
    ],
)
def test_any_other_child_token_is_refused(child):
    with pytest.raises(ac.WorkloadIdentityError):
        ac.verify_workload_token(_child(**child), _identity())


def test_the_agent_service_account_is_the_installed_services_name():
    from udcs_agent.service import SERVICE_NAME

    assert ac.AGENT_SERVICE_ACCOUNT == rf"NT SERVICE\{SERVICE_NAME}"


# -- when it applies, and what happens when it cannot -----------------------------------------


def test_the_path_is_chosen_by_the_real_token_only(monkeypatch):
    """Other tests fake these two to act as the service. Neither may turn the restricted
    path on, nor (in the service) off."""
    import udcs_agent.jobs as agent_jobs

    if ac.own_token().user == SYSTEM:
        pytest.skip("this process is LocalSystem")
    monkeypatch.setattr(agent_jobs, "running_as_local_system", lambda: True)
    monkeypatch.setattr(ac, "current_user_sid", lambda: SYSTEM)
    assert ac.workload_identity() is None
    monkeypatch.setattr(ac, "own_token", _system)
    monkeypatch.setattr(ac, "resolve_service_sid", lambda: SERVICE)
    monkeypatch.setattr(agent_jobs, "running_as_local_system", lambda: False)
    monkeypatch.setattr(ac, "current_user_sid", lambda: "S-1-5-21-1-2-3-1000")
    assert ac.workload_identity() == _identity()
    assert ac.workload_grant_sid() == SERVICE


def test_an_interactive_agent_keeps_naming_its_own_user():
    if ac.own_token().user == SYSTEM:
        pytest.skip("this process is LocalSystem")
    assert ac.workload_grant_sid() == ac.current_user_sid()


@pytest.fixture
def broken_service(monkeypatch):
    """A LocalSystem agent whose token has no service SID (sidtype none)."""
    monkeypatch.setattr(ac, "own_token", lambda: _system(groups={SERVICE: "gone"}))
    monkeypatch.setattr(ac, "resolve_service_sid", lambda: SERVICE)
    created = []
    monkeypatch.setattr(ac._advapi, "CreateProcessAsUserW", lambda *a: created.append(a))
    return created


def test_without_the_service_sid_nothing_is_launched(tmp_path, broken_service):
    from udcs_agent.winplat.jobs import JobObject

    iso = AppContainerIsolation(tmp_path / "data", python=str(tmp_path / "py" / "python.exe"))
    (tmp_path / "py").mkdir()
    with pytest.raises(IsolationUnavailable, match="service SID"):
        iso.ensure_runtime()
    iso._capability = ac.capability_sid(ac.RUNTIME_CAPABILITY)  # as if it had worked before
    job = JobObject()
    try:
        with pytest.raises(IsolationUnavailable, match="service SID"):
            iso.launch("wt-broken", "synthetic", [], job, tmp_path / "w")
        with pytest.raises(IsolationUnavailable, match="service SID"):
            _launch(iso, job, _package(tmp_path / "pkg", "pass\n"), "wt-broken")
    finally:
        job.close()
    assert broken_service == []


def test_without_the_service_sid_the_inventory_reports_no_appcontainer(tmp_path, broken_service):
    from udcs_agent.diagnostics.isolation import detect_isolation

    caps = {c.name: c for c in detect_isolation(tmp_path)}
    for name in ("appcontainer", "appcontainer_lpac"):
        assert not caps[name].available and not caps[name].verified
        assert "service SID" in caps[name].detail
    assert broken_service == []


# -- real launches ----------------------------------------------------------------------------


def _logon_sid() -> str:
    return next(s for s, a in ac.own_token().groups.items() if a & 0xC0000000 == 0xC0000000)


def _private_station() -> dict:
    """What the service has: a window station of its own. Without a name an ordinary user
    may create one too (Windows names it after the logon session)."""
    station = ac._user32.CreateWindowStationW(None, 0, ac._WINSTA_ALL, None)
    ac.api.check(station, "CreateWindowStationW")
    previous = ac._user32.GetProcessWindowStation()
    ac.api.check(ac._user32.SetProcessWindowStation(station), "SetProcessWindowStation")
    try:
        name = f"UDCSTest{os.getpid()}"
        desktop = ac._user32.CreateDesktopW(name, None, None, 0, ac._DESKTOP_ALL, None)
    finally:
        ac._user32.SetProcessWindowStation(previous)
    ac.api.check(desktop, "CreateDesktopW")
    capability = ac.capability_sid(ac.RUNTIME_CAPABILITY)
    ac._grant_window_object(station, capability, ac._WINSTA_ALL)
    ac._grant_window_object(desktop, capability, ac._DESKTOP_FOR_WORKLOADS)
    path = f"{ac._object_name(station)}\\{name}"
    return {"path": path, "winsta": station, "desktop": desktop, "private_station": True}


@pytest.fixture(params=["user", "logon"])
def identity(request, monkeypatch):
    own = ac.own_token()
    if own.user == SYSTEM:
        pytest.skip("the service path is measured from the installed service")
    if request.param == "user":
        chosen = ac.WorkloadIdentity(own.user)
        monkeypatch.setattr(ac, "_desktop_state", _private_station())
    else:
        must_deny = {own.user} | ({ADMINS} & own.groups.keys())
        chosen = ac.WorkloadIdentity(_logon_sid(), frozenset(must_deny))
    monkeypatch.setattr(ac, "workload_identity", lambda: chosen)
    return chosen


@pytest.fixture(scope="module")
def interpreter(tmp_path_factory):
    """A copy of the interpreter for the grants made here. The logon SID is the same for every
    process of the session, so removing its grant from the shared interpreter takes the
    standard library away from any other restricted child running at that moment: each later
    import fails as ModuleNotFoundError (measured, a GPU run beside these tests)."""
    source = Path(getattr(sys, "_base_executable", sys.executable)).parent
    home = tmp_path_factory.mktemp("python")
    for item in source.iterdir():
        if item.suffix.lower() in (".exe", ".dll"):
            shutil.copy2(item, home)
    shutil.copytree(source / "DLLs", home / "DLLs")
    skip = shutil.ignore_patterns("site-packages", "test", "__pycache__")
    shutil.copytree(source / "Lib", home / "Lib", ignore=skip)
    return home / Path(getattr(sys, "_base_executable", sys.executable)).name


@pytest.fixture
def isolation(tmp_path, identity, interpreter):
    backend = AppContainerIsolation(tmp_path / "data", python=str(interpreter))
    backend.ensure_runtime()
    return backend


def _package(root: Path, code: str) -> Path:
    (root / "src").mkdir(parents=True)
    (root / "src" / "main.py").write_text(code, encoding="utf-8")
    (root / "src" / "input.txt").write_text("approved input", encoding="utf-8")
    for name in ("out", "state", "logs", "tmp"):
        (root / name).mkdir()
    return root


def _launch(iso, job, root: Path, workload_id: str, args=()):
    return iso.launch_package(
        workload_id,
        job,
        root,
        entry=root / "src" / "main.py",
        args=list(args),
        import_paths=[root / "src", iso.runtime],
        read_only=(root / "src",),
        writable=tuple(root / n for n in ("out", "state", "logs", "tmp")),
    )


def _run(iso, root: Path, workload_id: str, args=()) -> dict:
    from udcs_agent.winplat.jobs import JobObject

    job = JobObject()
    try:
        process = _launch(iso, job, root, workload_id, args)
        code = process.wait(90)
        process.close()
    finally:
        job.close()
        iso.release(workload_id)
    err = root / "logs" / "stderr.txt"
    detail = err.read_text(encoding="utf-8") if err.exists() else "no stderr"
    assert code == 0, f"exit {(code or 0) & 0xFFFFFFFF:#x}: {detail}"
    return json.loads((root / "out" / "report.json").read_text(encoding="utf-8"))


CHILD = r"""
import ctypes, json, os, socket, subprocess, sys, tempfile
from ctypes import wintypes
from isolation_probe import _token

adv = ctypes.WinDLL("advapi32", use_last_error=True)
k32 = ctypes.WinDLL("kernel32", use_last_error=True)
k32.GetCurrentProcess.restype = wintypes.HANDLE
adv.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.c_void_p]
adv.GetTokenInformation.argtypes = [
    wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD, ctypes.c_void_p]
adv.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.LPWSTR)]

class SAA(ctypes.Structure):
    _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", wintypes.DWORD)]

def info(cls):
    size = wintypes.DWORD()
    adv.GetTokenInformation(token, cls, None, 0, ctypes.byref(size))
    buf = ctypes.create_string_buffer(size.value)
    if not adv.GetTokenInformation(token, cls, buf, size, ctypes.byref(size)):
        raise ctypes.WinError(ctypes.get_last_error())
    return buf

def text(sid):
    out = wintypes.LPWSTR()
    if not adv.ConvertSidToStringSidW(sid, ctypes.byref(out)):
        raise ctypes.WinError(ctypes.get_last_error())
    return out.value

token = wintypes.HANDLE()
if not adv.OpenProcessToken(k32.GetCurrentProcess(), 8, ctypes.byref(token)):
    raise ctypes.WinError(ctypes.get_last_error())
raw = info(2)
count = wintypes.DWORD.from_buffer(raw).value
groups = (SAA * count).from_buffer(raw, ctypes.sizeof(ctypes.c_void_p))
user = SAA.from_buffer(info(1))
report = {
    "token": _token(),
    "user": [text(user.Sid), user.Attributes],
    "groups": {text(g.Sid): g.Attributes for g in groups},
    "input": open("src/input.txt").read(),
    "flags": [sys.flags.isolated, sys.flags.no_site, sys.flags.dont_write_bytecode],
}

def attempt(name, fn):
    try:
        report[name] = ["ok", str(fn())[:200]]
    except Exception as exc:
        report[name] = ["denied", type(exc).__name__ + ": " + str(exc)[:200]]

def write(path, data="x", mode="w"):
    with open(path, mode) as f:
        f.write(data)

def write_dac(path):
    k32.CreateFileW.restype = wintypes.HANDLE
    handle = k32.CreateFileW(path, 0x00040000, 7, None, 3, 0, None)
    if handle in (None, ctypes.c_void_p(-1).value):
        raise ctypes.WinError(ctypes.get_last_error())
    k32.CloseHandle(wintypes.HANDLE(handle))

# Files the child makes itself (ADR 0004 open item 2).
os.makedirs("out/deep/er")
write("out/deep/er/own.txt", "first")
attempt("own_read", lambda: open("out/deep/er/own.txt").read())
attempt("own_append", lambda: write("out/deep/er/own.txt", " second", "a"))
attempt("own_overwrite", lambda: write("out/deep/er/own.txt", "third"))
attempt("own_rename", lambda: os.replace("out/deep/er/own.txt", "out/deep/renamed.txt"))
attempt("own_reread", lambda: open("out/deep/renamed.txt").read())
write("state/gone.txt")
attempt("own_delete", lambda: os.remove("state/gone.txt"))
attempt("own_rmdir", lambda: os.rmdir("out/deep/er"))
attempt("own_write_dac", lambda: write_dac("out/deep/renamed.txt"))
def temporary():
    with tempfile.NamedTemporaryFile("w+") as f:
        f.write("t")
        return f.name
attempt("tempfile", temporary)
def temporary_folder():
    with tempfile.TemporaryDirectory() as folder:
        write(os.path.join(folder, "x"))
        return folder
attempt("tempdir", temporary_folder)
grandchild = (
    "import tempfile; open('out/grandchild.txt', 'w').write('hi');"
    "tempfile.TemporaryFile().close()")
attempt("child_process", lambda: subprocess.run(
    [sys.executable, "-I", "-S", "-B", "-c", grandchild], check=True, timeout=60).returncode)

attempt("write_source", lambda: write("src/main.py", "#", "a"))
target = json.loads(sys.argv[1])
attempt("read_secret", lambda: open(target["secret"], "rb").read())
attempt("socket", lambda: socket.socket())
attempt("connect", lambda: socket.create_connection(("127.0.0.1", target["port"]), timeout=3))
json.dump(report, open("out/report.json", "w"))
"""


def test_a_restricted_child_runs_python_and_holds_only_the_allowlist(tmp_path, isolation, identity):
    from udcs_agent.packages import remove_staging

    secret = tmp_path / "data" / "node-credential.bin"
    secret.write_bytes(b"NODE SECRET")
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(0.2)
    root = _package(tmp_path / "data" / "staging" / "j-1", CHILD)
    try:
        args = [json.dumps({"secret": str(secret), "port": listener.getsockname()[1]})]
        report = _run(isolation, root, "wt-real", args)
        with pytest.raises(OSError):
            listener.accept()
    finally:
        listener.close()
    print(json.dumps(report, indent=1))

    # The token, as the child itself sees it (not through the agent's own read-back).
    enabled = {s for s, a in report["groups"].items() if a & 0x4 and not a & 0x30}
    user, user_attributes = report["user"]
    assert enabled | ({user} - {s for s in [user] if user_attributes & DENY}) == {
        USERS,
        EVERYONE,
        identity.grant_sid,
    }
    assert all(a & 0x30 for s, a in report["groups"].items() if s not in identity.enabled)
    assert bool(user_attributes & DENY) == (identity.grant_sid != user)
    assert report["token"]["is_appcontainer"] and report["token"]["integrity_rid"] <= 0x1000
    assert {p["name"] for p in report["token"]["privileges"]} <= {"SeChangeNotifyPrivilege"}
    assert report["flags"] == [1, 1, 1]

    # What a workload needs works.
    assert report["input"] == "approved input"
    for name in (
        "own_read",
        "own_append",
        "own_overwrite",
        "own_rename",
        "own_reread",
        "own_delete",
        "own_rmdir",
        "tempfile",
        "tempdir",
        "child_process",
    ):
        assert report[name][0] == "ok", (name, report[name])
    assert report["own_reread"][1] == "third"
    for name in ("tempfile", "tempdir"):  # inside the storage limit
        assert Path(report[name][1]).parent == root / "tmp"
    # What it must not do is still refused.
    # own_write_dac: open item 2. Owning a file gives the child no right to change its ACL.
    for name in ("write_source", "read_secret", "socket", "connect", "own_write_dac"):
        assert report[name][0] == "denied", (name, report[name])

    # The agent can read and delete everything the child made.
    assert (root / "out" / "deep" / "renamed.txt").read_text() == "third"
    assert (root / "out" / "grandchild.txt").read_text() == "hi"
    remove_staging(root)
    assert not root.exists()


IMPORT_ALL = """
import importlib, json, sys
result = {}
for name in sorted(sys.stdlib_module_names - {"antigravity", "this"}):
    try:
        importlib.import_module(name)
        result[name] = "ok"
    except BaseException as exc:
        result[name] = type(exc).__name__ + ": " + str(exc)
json.dump(result, open("out/report.json", "w"))
"""


def test_every_standard_module_imports_as_without_the_restriction(tmp_path, isolation, monkeypatch):
    """Python reports a file it may not read as a missing module, so a grant that does not
    reach part of the interpreter shows up only when something imports that part."""
    restricted = _run(isolation, _package(tmp_path / "restricted", IMPORT_ALL), "wt-imports")
    monkeypatch.setattr(ac, "workload_identity", lambda: None)
    plain_iso = AppContainerIsolation(tmp_path / "data", python=isolation.python)
    plain = _run(plain_iso, _package(tmp_path / "plain", IMPORT_ALL), "wt-imports-plain")
    assert {k: v for k, v in restricted.items() if v != plain[k]} == {}
    assert restricted["modulefinder"] == "ok"
    assert sum(v == "ok" for v in restricted.values()) > 200


def test_the_selftest_passes_with_a_restricted_token(tmp_path, isolation):
    from udcs_agent.diagnostics.isolation import detect_isolation, run_selftest

    report = run_selftest(tmp_path / "selftest", isolation)
    failed = [c for c in report["checks"] if not c["pass"]]
    assert not failed, json.dumps(failed, indent=1)
    assert report["kill_tree"]["pass"], report["kill_tree"]
    caps = {c.name: c for c in detect_isolation(tmp_path)}
    assert caps["appcontainer"].verified and caps["appcontainer_lpac"].verified


def test_the_token_is_checked_before_the_process_runs(tmp_path, isolation, monkeypatch):
    """A wrong token ends the process while it is still suspended: no user code has run."""
    import psutil

    from udcs_agent.winplat import api
    from udcs_agent.winplat.jobs import JobObject

    resumed, seen = [], []
    real_resume, real_token = api.ResumeThread, ac.process_token

    def process_token(handle):
        pid = ac.api.kernel32.GetProcessId(ctypes.c_void_p(int(handle)))
        if pid == os.getpid():
            return real_token(handle)
        seen.append(pid)
        assert resumed == []
        view = real_token(handle)
        return dataclasses.replace(view, groups={**view.groups, DOMAIN_GROUP: ON})

    monkeypatch.setattr(api, "ResumeThread", lambda h: resumed.append(h) or real_resume(h))
    monkeypatch.setattr(ac, "process_token", process_token)
    root = _package(tmp_path / "pkg", "open('out/ran.txt', 'w').write('x')\n")
    job = JobObject()
    try:
        with pytest.raises(IsolationUnavailable, match=DOMAIN_GROUP):
            _launch(isolation, job, root, "wt-verify")
    finally:
        job.close()
        isolation.release("wt-verify")
    assert seen and resumed == []
    psutil.wait_procs([psutil.Process(p) for p in seen if psutil.pid_exists(p)], timeout=5)
    assert not any(psutil.pid_exists(p) for p in seen)
    assert not (root / "out" / "ran.txt").exists()


# -- invariant 1: the service SID is never granted on agent-private data ------------------------


def _explicit_and_inherited(path: Path) -> set[str]:
    import win32security as ws

    sd = ws.GetNamedSecurityInfo(str(path), ws.SE_FILE_OBJECT, ws.DACL_SECURITY_INFORMATION)
    dacl = sd.GetSecurityDescriptorDacl()
    return {ws.ConvertSidToStringSid(dacl.GetAce(i)[2]) for i in range(dacl.GetAceCount())}


def test_a_launch_grants_the_service_sid_only_on_workload_folders(tmp_path, monkeypatch):
    """Every real grant of both launch paths, on a data directory holding everything the
    agent keeps private. Only the process creation is replaced."""
    monkeypatch.setattr(ac, "workload_identity", _identity)
    monkeypatch.setattr(ac, "workload_desktop", lambda capability: "none")
    monkeypatch.setattr(ac, "launch_in_appcontainer", lambda *a, **k: None)
    monkeypatch.setattr(ac, "set_ui_restrictions", lambda job: None)
    data = tmp_path / "data"
    private = [
        "node-credential.bin",
        "config.json",
        "controller-ca.pem",
        "jobs/assignments.json",
        "status/governor.json",
        "logs/agent.log",
        "cas/ab/abcd",
        "diagnostics/isolation-result.json",
        "workloads/registry.json",
        "staging/other-1/src/main.py",
    ]
    for name in private:
        (data / name).parent.mkdir(parents=True, exist_ok=True)
        (data / name).write_text("private")
    python = tmp_path / "python" / "python.exe"
    python.parent.mkdir()
    python.write_bytes(b"")
    iso = AppContainerIsolation(data, python=str(python))
    root = _package(data / "staging" / "mine-1", "pass\n")
    try:
        _launch(iso, None, root, "wt-grants")
        iso.launch("wt-grants", "synthetic", [], None, data / "workloads" / "wt-grants")
    finally:
        iso.release("wt-grants")
    # collect_outputs() makes the agent's private copy here once the workload is gone.
    (root / "collected").mkdir()
    (root / "collected" / "000000").write_text("private copy")

    granted = {
        p.relative_to(data).as_posix()
        for p in [data, *data.rglob("*")]
        if SERVICE in _explicit_and_inherited(p)
    }
    assert {"runtime", "staging/mine-1", "staging/mine-1/src", "staging/mine-1/out"} <= granted
    assert "workloads/wt-grants" in granted
    allowed = ("runtime", "staging/mine-1", "workloads/wt-grants")
    assert [g for g in granted if not (g + "/").startswith(tuple(a + "/" for a in allowed))] == []
    assert [g for g in granted if "collected" in g] == []

    # A restarted agent accepts exactly this directory, leftovers included, and still sees
    # the service SID (or any package) on anything else.
    monkeypatch.setattr(ac, "resolve_service_sid", lambda: SERVICE)
    _trust_this_user(monkeypatch, tmp_path)
    assert acl.insecure_reason(data) is None
    ac.grant(data / "cas", SERVICE, ac.MODIFY)
    assert SERVICE in acl.insecure_reason(data)


def _trust_this_user(monkeypatch, folder: Path) -> None:
    """The tests' folders belong to the user running them, not to SYSTEM."""
    sids = _explicit_and_inherited(folder) | {ac.own_token().user}
    monkeypatch.setattr(acl, "_TRUSTED", acl._TRUSTED | sids)


PACKAGE = "S-1-15-2-1-2-3-4-5-6-7"


@pytest.mark.parametrize(
    ("folder", "sid", "accepted"),
    [
        ("workloads/job-1", PACKAGE, True),
        ("workloads/job-1", SERVICE, True),
        ("staging/j-1/out", PACKAGE, True),
        ("staging/j-1/state", SERVICE, True),
        ("staging/j-1/logs", PACKAGE, True),
        ("staging/j-1/tmp", SERVICE, True),
        ("workloads/job-1", "S-1-5-32-545", False),  # BUILTIN\Users
        ("workloads/job-1", "S-1-15-2-1", False),  # ALL APPLICATION PACKAGES
        ("staging/j-1/out", "S-1-5-80-9-9-9-9-9", False),  # another service
        ("workloads", PACKAGE, False),
        ("workloads/requests", PACKAGE, False),  # the agent's own request queue
        ("workloads/requests", SERVICE, False),
        ("staging", SERVICE, False),
        ("staging/j-1", PACKAGE, False),
        ("staging/j-1/src", SERVICE, False),
        ("staging/j-1/collected", PACKAGE, False),
        ("runtime", SERVICE, False),
        ("cas", SERVICE, False),
        ("logs", PACKAGE, False),
        ("staging/logs", PACKAGE, False),
    ],
)
def test_a_restart_accepts_workload_writes_only_where_workloads_write(
    tmp_path, monkeypatch, folder, sid, accepted
):
    monkeypatch.setattr(ac, "resolve_service_sid", lambda: SERVICE)
    data = tmp_path / "data"
    (data / folder).mkdir(parents=True)
    (data / folder / "file.bin").write_text("x")
    _trust_this_user(monkeypatch, tmp_path)
    assert acl.insecure_reason(data) is None
    ac.grant(data / folder, sid, ac.MODIFY)
    reason = acl.insecure_reason(data)
    assert (reason is None) if accepted else (sid in reason), reason


def test_a_file_beside_the_workload_folders_is_not_theirs(tmp_path, monkeypatch):
    data = tmp_path / "data"
    (data / "workloads").mkdir(parents=True)
    (data / "workloads" / "registry.json").write_text("{}")
    _trust_this_user(monkeypatch, tmp_path)
    ac.grant(data / "workloads" / "registry.json", PACKAGE, ac.MODIFY)
    assert PACKAGE in acl.insecure_reason(data)


# -- grants never follow a link ----------------------------------------------------------------


def _junction(link: Path, target: Path) -> None:
    import _winapi

    if link.exists():
        link.rmdir()
    _winapi.CreateJunction(str(target), str(link))


def test_a_relaunch_with_a_junctioned_state_folder_is_refused(tmp_path, monkeypatch):
    """state/ survives an eviction. A package that turned it into a link must not make the
    agent, as SYSTEM, open the link's target to it."""
    iso = AppContainerIsolation(tmp_path / "data")
    victim = tmp_path / "data" / "cas"
    victim.mkdir(parents=True)
    (victim / "blob").write_text("private")
    root = _package(
        tmp_path / "data" / "staging" / "j-1",
        "import json\njson.dump(1, open('out/report.json', 'w'))\n",
    )
    assert _run(iso, root, "wt-junction") == 1
    launched = []
    monkeypatch.setattr(ac, "launch_in_appcontainer", lambda *a, **k: launched.append(a))
    try:
        for name in ("state", "out", "tmp"):
            before = _explicit_and_inherited(victim), _explicit_and_inherited(victim / "blob")
            for leftover in (root / name).iterdir():
                leftover.unlink()
            _junction(root / name, victim)
            with pytest.raises(IsolationUnavailable, match="link"):
                _launch(iso, None, root, "wt-junction")
            after = _explicit_and_inherited(victim), _explicit_and_inherited(victim / "blob")
            assert after == before
            (root / name).rmdir()
        workdir = tmp_path / "data" / "workloads" / "wt-junction"
        workdir.parent.mkdir(exist_ok=True)
        _junction(workdir, victim)
        with pytest.raises(IsolationUnavailable, match="link"):
            iso.launch("wt-junction", "synthetic", [], None, workdir)
        assert sorted(p.name for p in victim.iterdir()) == ["blob"]  # no tmp/ made through it
    finally:
        iso.release("wt-junction")
    assert launched == []


def test_a_grant_outside_the_workloads_folder_is_refused(tmp_path):
    root, other = tmp_path / "root", tmp_path / "other"
    (other / "deep").mkdir(parents=True)
    root.mkdir()
    _junction(root / "link", other)
    for path in (other, root / "link", root / "link" / "deep", root / ".." / "other"):
        with pytest.raises(ac.AppContainerError):
            ac.grant(path, SERVICE, ac.MODIFY, within=root)
    assert SERVICE not in _explicit_and_inherited(other) | _explicit_and_inherited(other / "deep")
    ac.grant(root, SERVICE, ac.MODIFY, within=root)
    assert SERVICE in _explicit_and_inherited(root)


def test_a_narrower_grant_replaces_an_older_inherited_one(tmp_path):
    root = tmp_path / "root"
    (root / "collected").mkdir(parents=True)
    ac.grant(root, SERVICE, ac.READ_EXECUTE)
    assert SERVICE in _explicit_and_inherited(root / "collected")
    ac.grant(root, SERVICE, ac.READ_EXECUTE, inherit=False)
    assert SERVICE in _explicit_and_inherited(root)
    assert SERVICE not in _explicit_and_inherited(root / "collected")


# -- LocalSystem never starts a workload with its own token ------------------------------------


def _catalog_state(tmp_path, monkeypatch, isolation):
    from udcs_agent.governor.classifier import Assessment
    from udcs_agent.winplat import launch
    from udcs_agent.workloads.manager import WorkloadManager, WorkloadSpec
    from udcs_shared.protection import ProtectionLevel, ProtectionPolicy

    host = []

    def launch_in_job(*args, **kwargs):
        host.append(args)
        raise OSError("host launch")

    monkeypatch.setattr(launch, "launch_in_job", launch_in_job)
    policy, level = ProtectionPolicy(), ProtectionLevel.OPEN
    manager = WorkloadManager(tmp_path / "m", restart_backoff_seconds=0, isolation=isolation)
    try:
        manager.add(WorkloadSpec(id="catalog", kind="cpu"))  # isolation="host"
        for _ in range(8):
            manager.enforce(policy.envelopes[level], Assessment(level, ()), policy, 16 * 2**30)
        return manager.states()["catalog"].value, host
    finally:
        manager.shutdown()


@pytest.mark.parametrize("token", ["system", "unreadable", "interactive"])
@pytest.mark.parametrize("backend", [True, False])
def test_a_host_level_job_is_never_run_with_the_system_token(tmp_path, monkeypatch, token, backend):
    def own_token():
        if token == "unreadable":
            raise ac.WorkloadIdentityError("cannot read a process token")
        return _system(groups={SERVICE: "gone"})

    if token != "interactive":
        monkeypatch.setattr(ac, "own_token", own_token)
        monkeypatch.setattr(ac, "resolve_service_sid", lambda: SERVICE)
    python = tmp_path / "py" / "python.exe"
    python.parent.mkdir()
    iso = AppContainerIsolation(tmp_path / "data", python=str(python)) if backend else None
    state, host = _catalog_state(tmp_path, monkeypatch, iso)
    assert state == "failed"
    assert bool(host) == (token == "interactive")


def test_a_system_agent_without_isolation_offers_no_capacity(tmp_path, monkeypatch):
    import udcs_agent.jobs as agent_jobs
    from udcs_agent.governor.engine import AdmissionView
    from udcs_shared.protection import ProtectionLevel, ProtectionPolicy

    level = ProtectionLevel.OPEN
    fields = {f.name for f in dataclasses.fields(AdmissionView)}
    values = {
        "level": level,
        "reasons": (),
        "envelope": ProtectionPolicy().envelopes[level],
        "maintenance": False,
        "memory_total_bytes": 16 * 2**30,
        "udcs_memory_bytes": 0,
    }
    assert fields == values.keys()
    view = AdmissionView(**values)
    sync = agent_jobs.JobSync(
        tmp_path, snapshot=lambda prefix: {}, admission=lambda: view, has_gpu=False
    )
    monkeypatch.setattr(agent_jobs, "running_as_local_system", lambda: True)
    assert not sync.capacity().accept
    assert "isolation" in sync.capacity().reason
    sync.set_isolation("appcontainer")
    assert sync.capacity().accept
    sync.set_isolation("host")
    monkeypatch.setattr(agent_jobs, "running_as_local_system", lambda: False)
    assert sync.capacity().accept


def test_a_checkpoint_is_not_read_through_a_link(tmp_path):
    from udcs_agent.jobs import JobSync

    other = tmp_path / "other"
    other.mkdir()
    (other / "checkpoint.bin").write_bytes(b"another job's state")
    root = tmp_path / "root"
    root.mkdir()
    _junction(root / "state", other)
    sent = []
    controller = type("C", (), {"put_checkpoint": lambda self, *a: sent.append(a)})()
    sync = JobSync(tmp_path, snapshot=lambda p: {}, admission=lambda: None, has_gpu=False)
    entry = {"phase": "ready", "attempt": 1, "run": {"root": str(root)}}
    sync._upload_package_checkpoint(controller, "0" * 32, entry)
    assert sent == []


# Every place that writes a Windows ACL in the agent. A new one must be reviewed against
# ADR 0004 invariant 1 (never the service SID on agent-private data) and added here.
ACL_CALLS = {
    ("diagnostics/isolation.py", "grant", "scratch / 'other'", "other_sid"),
    ("diagnostics/isolation.py", "grant", "scratch / 'other'", "ac.workload_grant_sid()"),
    ("workloads/isolation.py", "grant", "self.runtime", "capability"),
    ("workloads/isolation.py", "grant", "self.runtime", "grant_sid"),
    ("workloads/isolation.py", "grant", "self.python_home", "capability"),
    ("workloads/isolation.py", "grant", "self.python_home", "grant_sid"),
    ("workloads/isolation.py", "grant", "workdir", "package"),
    ("workloads/isolation.py", "grant", "workdir", "grant_sid"),
    ("workloads/isolation.py", "grant", "root", "package"),
    ("workloads/isolation.py", "grant", "root", "grant_sid"),
    ("workloads/isolation.py", "grant", "path", "package"),
    ("workloads/isolation.py", "grant", "path", "grant_sid"),
}
ACL_WRITERS = re.compile(
    r"SetNamedSecurityInfo|SetSecurityInfo|SetFileSecurity|SetKernelObjectSecurity"
    r"|SetEntriesInAcl|AddAccessAllowed\w*|SetSecurityDescriptorDacl|icacls|Set-Acl",
    re.I,
)


def test_every_acl_the_agent_writes_is_a_reviewed_one():
    calls, writers, names, unbounded = set(), set(), set(), set()
    for path in SRC.rglob("*.py"):
        name = path.relative_to(SRC).as_posix()
        text = path.read_text(encoding="utf-8")
        if ACL_WRITERS.search(text):
            writers.add(name)
        if re.search(r"workload_grant_sid|resolve_service_sid|NT SERVICE\\", text):
            names.add(name)
        for node in ast.walk(ast.parse(text)):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                if node.func.attr == "grant" and len(node.args) == 3:
                    target, sid = (ast.unparse(a) for a in node.args[:2])
                    calls.add((name, "grant", target, sid))
                    if "within" not in {k.arg for k in node.keywords}:
                        unbounded.add(target)
    assert calls == ACL_CALLS
    assert unbounded == {"self.python_home"}  # no workload can write there
    assert writers == {"winplat/appcontainer.py"}  # grant(), revoke(), token and desktop DACLs
    assert names == {
        "winplat/appcontainer.py",
        "winplat/acl.py",  # recognises it on workload folders; grants nothing
        "workloads/isolation.py",
        "diagnostics/isolation.py",
    }


def test_the_installer_grants_agent_data_to_system_and_administrators_only():
    scripts = sorted((ROOT / "infrastructure" / "windows").glob("*.ps1"))
    assert any(s.name == "install-agent.ps1" for s in scripts)
    grants = 0
    for script in scripts:
        code = "\n".join(
            line.split("#", 1)[0] for line in script.read_text(encoding="utf-8-sig").splitlines()
        )
        assert not re.search(r"NT SERVICE\\|S-1-5-80-1350923073", code, re.I), script.name
        assert not re.search(r"Set-Acl|AddAccessRule|SetAccessRule|\bcacls\b|sdset", code, re.I)
        for line in code.splitlines():
            if re.search(r"/grant", line, re.I):
                grants += 1
                trustees = re.findall(r"'([^':]+):\(", line)
                assert set(trustees) == {"*S-1-5-18", "*S-1-5-32-544"}, (script.name, line)
                assert "/inheritance:r" in line, (script.name, line)
    assert grants == 1
    wxs = (ROOT / "installer" / "windows" / "UDCSAgent.wxs").read_text(encoding="utf-8")
    assert not re.search(r"PermissionEx|<Permission\b", wxs)


def test_the_installed_service_sid_is_unrestricted_by_the_installer():
    """The restricted token needs the service SID in the agent's token."""
    text = (ROOT / "infrastructure" / "windows" / "install-agent.ps1").read_text("utf-8-sig")
    assert re.search(r"sc\.exe sidtype \$ServiceName unrestricted", text)
    assert os.name == "nt"
