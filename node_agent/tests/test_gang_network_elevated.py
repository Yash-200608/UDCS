"""M6c elevated integration tests (docs/design/m6c-gang-network.md, "Elevated integration
tests" 1-5). They create and remove REAL Windows Firewall rules.

Safety: every rule is named inside a random throwaway scope (`UDCS-gang-<random 8 hex>-...`)
or `UDCS-exp-m6c-test-<random>-...`; decoys are created DISABLED with a documentation
address; everything is removed by exact name in `finally`. Skipped unless on win32 in an
elevated session (item 4 is the reverse: it runs only when NOT elevated).

Not run by the test engineer (no elevation granted); never executed against this code.
"""

from __future__ import annotations

import json
import os
import secrets
import subprocess
import sys
import time
import uuid

import pytest

from udcs_agent.gang_network import GangNetworkError
from udcs_agent.winplat import firewall as fw


def _is_admin() -> bool:
    if sys.platform != "win32":
        return False
    import ctypes

    return bool(ctypes.windll.shell32.IsUserAnAdmin())


elevated_only = pytest.mark.skipif(
    not _is_admin(), reason="needs win32 and an elevated session (IsUserAnAdmin)"
)
pytestmark = pytest.mark.elevated

DOC_PEER = "192.0.2.1"  # RFC 5737 documentation address: never routable
DOC_OWN = "192.0.2.2"
PORTS = [(29500, 29999), (49152, 65535)]


# A shared GitHub runner is far slower than a lab PC: one needed 44.9 s to apply the rules,
# another passed the product's 60 s limit. These tests check behaviour, not speed (E12's
# speed gate is for lab PCs, about 3 s on 262cc47030b1).
CI_TIMEOUT_SECONDS = 240.0


def _backend():
    runner = getattr(fw, "run_powershell", None)
    kwargs = {"timeout": CI_TIMEOUT_SECONDS}
    return fw.PowerShellFirewall(runner, **kwargs) if runner else fw.PowerShellFirewall(**kwargs)


def _ps(script: str, **env: str) -> str:
    """A read-only/cleanup PowerShell helper with data passed in the environment."""
    root = os.environ.get("SystemRoot", r"C:\Windows")
    exe = rf"{root}\System32\WindowsPowerShell\v1.0\powershell.exe"
    done = subprocess.run(  # noqa: S603
        [exe, "-NoProfile", "-NonInteractive", "-Command", script],
        env={"SystemRoot": root, **env},
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    return done.stdout.strip()


def _active_names(scope: str) -> list[str]:
    out = _ps(
        "Get-NetFirewallRule -PolicyStore ActiveStore -ErrorAction SilentlyContinue | "
        "Where-Object { $_.Name -like ('*' + $env:T_KEY + '*') } | "
        "ForEach-Object { $_.Name } | ConvertTo-Json -Compress",
        T_KEY=scope,
    )
    if not out:
        return []
    data = json.loads(out)
    return [data] if isinstance(data, str) else list(data)


def _remove_exact(names: list[str]) -> None:
    if names:
        _ps(
            "foreach ($n in ($env:T_NAMES | ConvertFrom-Json)) { "
            "Remove-NetFirewallRule -Name $n -ErrorAction SilentlyContinue }",
            T_NAMES=json.dumps(names),
        )


def _decoy(name: str) -> None:
    """A DISABLED allow rule for a documentation address: it can affect nothing."""
    _ps(
        "New-NetFirewallRule -Name $env:T_NAME -DisplayName $env:T_NAME -Enabled False "
        "-Direction Outbound -Action Allow -Protocol TCP -RemoteAddress 192.0.2.77 "
        "-RemotePort 9 | Out-Null",
        T_NAME=name,
    )


@pytest.fixture
def profile():
    from udcs_agent.winplat import appcontainer as ac

    names: list[str] = []

    def make():
        name = "udcs.m6ctest." + uuid.uuid4().hex[:12]
        names.append(name)
        return ac.ensure_profile(name)

    yield make
    for name in names:
        try:
            ac.delete_profile(name)
        except OSError:
            pass


def _rules(scope, job, sid, attempt=1, peers=(DOC_PEER, DOC_OWN), own=DOC_OWN):
    return fw.build_rule_set(scope, job, attempt, sid, own, list(peers), PORTS)


@elevated_only
def test_1_apply_readback_and_remove_for_a_throwaway_profile(profile):
    """Elevated 1 and 5 (latency)."""
    scope, job, sid = secrets.token_hex(4), str(uuid.uuid4()), profile()
    backend = _backend()
    try:
        started = time.monotonic()
        backend.apply(_rules(scope, job, sid))
        latency = time.monotonic() - started
        assert len(_active_names(scope)) == len(fw.ROLES), "ActiveStore must show every rule"
        backend.remove_job(scope, job)
        assert _active_names(scope) == []
        assert latency <= CI_TIMEOUT_SECONDS, f"apply took {latency:.1f}s"
        print(f"M6C_LATENCY apply={latency:.2f}s")
    finally:
        try:
            backend.sweep(scope)
        finally:
            _remove_exact(_active_names(scope))
    assert _active_names(scope) == [], "nothing may remain"


@elevated_only
def test_5_status_remove_and_sweep_latency_is_within_budget():
    backend = _backend()
    scope = secrets.token_hex(4)
    timings = {}
    for name, call in (("status", backend.status), ("sweep", lambda: backend.sweep(scope))):
        started = time.monotonic()
        call()
        timings[name] = time.monotonic() - started
    print("M6C_LATENCY", {k: round(v, 2) for k, v in timings.items()})
    # Bounded by the runner's hard per-call timeout. The design's 30 s gate (E12) is for a
    # lab PC (about 3 s measured on 262cc47030b1); a cold GitHub runner took 30.2 s for one
    # call, so 30 s here tested the CI machine, not UDCS.
    assert max(timings.values()) <= fw.TIMEOUT_SECONDS


@elevated_only
def test_2_sweep_removes_only_its_own_scope_and_leaves_every_decoy(profile):
    own, other = secrets.token_hex(4), secrets.token_hex(4)
    job, sid_a, sid_b = str(uuid.uuid4()), profile(), profile()
    backend = _backend()
    decoys = [
        f"UDCS-gang-{own}-{job}-1-in-block-extra",  # own scope but a trailing suffix
        f"UDCS-gang-{own}evil",  # not the documented shape
        f"UDCS-exp-m6c-test-{own}-decoy",  # not a gang rule at all
    ]
    try:
        backend.apply(_rules(own, job, sid_a))
        backend.apply(_rules(other, job, sid_b))
        for name in decoys:
            _decoy(name)
        backend.sweep(own)
        assert [n for n in _active_names(own) if fw.RULE_NAME_RE.fullmatch(n)] == []
        assert len(_active_names(other)) == len(fw.ROLES), "another scope's rules must survive"
        survivors = set(_active_names(own))
        assert set(decoys) <= survivors, "decoys must survive a sweep"
    finally:
        try:
            backend.sweep(other)
        finally:
            _remove_exact(decoys + _active_names(own) + _active_names(other))
    assert _active_names(own) == [] and _active_names(other) == []


def _lan_target():
    target = os.environ.get("UDCS_TEST_LAN_TARGET", "")
    host, _, port = target.rpartition(":")
    return (host, int(port)) if host and port.isdigit() else None


PROBE = r"""
import json, socket, sys
out = {}
for label, host, port in json.loads(sys.argv[1]):
    try:
        socket.create_connection((host, port), timeout=4).close()
        out[label] = "connected"
    except OSError as exc:
        out[label] = getattr(exc, "winerror", None) or exc.errno or str(exc)
open("probe.json", "w").write(json.dumps(out))
"""


def _run_probe(iso, root, sid, targets):
    """Launch the probe in an LPAC AppContainer holding the gang capability."""
    from udcs_agent.winplat import appcontainer as ac
    from udcs_agent.winplat.jobs import JobObject

    capability = iso.ensure_runtime()
    workdir = root / "probe"
    workdir.mkdir(parents=True, exist_ok=True)
    ac.grant(workdir, sid, ac.MODIFY)
    ac.grant(workdir, ac.workload_grant_sid(), ac.MODIFY)
    job = JobObject()
    ac.set_ui_restrictions(job)
    argv = [iso.python, "-I", "-S", "-B", "-c", PROBE, json.dumps(targets)]
    env = {"SystemRoot": os.environ.get("SystemRoot", r"C:\Windows"), "TEMP": str(workdir)}
    process = ac.launch_in_appcontainer(
        argv,
        job,
        iso.sandbox(sid, capability, network=True),
        cwd=workdir,
        env=env,
        desktop=ac.workload_desktop(capability),
    )
    try:
        assert process.wait(60) == 0, "the probe did not finish"
    finally:
        job.terminate(1)
        process.close()
        job.close()
    return json.loads((workdir / "probe.json").read_text())


@elevated_only
def test_3_confinement_blocks_non_peers_locally_and_the_host_is_unaffected(tmp_path, profile):
    """Elevated 3 (design E4): 10013 is a local block; 10061/timeouts mean the packet left."""
    from udcs_agent.winplat import appcontainer as ac
    from udcs_agent.workloads.isolation import AppContainerIsolation

    iso = AppContainerIsolation(tmp_path / "data")
    scope, job = secrets.token_hex(4), str(uuid.uuid4())
    workload = "job-" + uuid.uuid4().hex
    sid = ac.ensure_profile(iso.profile_name(workload))
    lan = _lan_target()
    targets = [("internet", "1.1.1.1", 443)] + ([("lan", *lan)] if lan else [])
    backend = _backend()
    try:
        backend.apply(_rules(scope, job, sid))
        result = _run_probe(iso, tmp_path, sid, targets)
        assert result["internet"] == 10013, result
        if lan:
            assert result["lan"] == 10013, result
        else:
            pytest.skip("UDCS_TEST_LAN_TARGET (ip:port) is not set: LAN confinement not proven")
        import socket

        socket.create_connection(lan, timeout=4).close()  # the host is not blocked
    finally:
        try:
            backend.sweep(scope)
        finally:
            _remove_exact(_active_names(scope))
            iso.release(workload)
    assert _active_names(scope) == []


@pytest.mark.skipif(
    sys.platform != "win32" or _is_admin(), reason="item 4 needs a NON-elevated win32 session"
)
def test_4_unelevated_apply_is_a_clean_error_and_creates_nothing(profile):
    scope, job = secrets.token_hex(4), str(uuid.uuid4())
    backend = _backend()
    try:
        with pytest.raises(GangNetworkError):
            backend.apply(_rules(scope, job, profile()))
    finally:
        _remove_exact(_active_names(scope))
    assert _active_names(scope) == []
