"""M6c wiring (docs/design/m6c-gang-network.md): JobSync paths (unit 7), the capacity flag
(unit 11), WorkloadSpec (unit 10), the grant gate in the manager and in launch_package
(unit 8), sandboxes (unit 9) and the wire (task 1).

GangNetwork here is the real class behind a fake firewall backend, so "exactly one eventual
removal" is observed at the backend. Manager, isolation and sandbox tests need Windows.
"""

from __future__ import annotations

import ast
import copy
import dataclasses
import ipaddress
import json
import re
import sys
import uuid
from pathlib import Path
from types import SimpleNamespace

import pytest

import udcs_agent.jobs as agent_jobs
from udcs_agent import gang_network
from udcs_agent.gang_network import GANG_CAPABILITIES, GangNetwork, GangNetworkError
from udcs_agent.governor.engine import AdmissionView
from udcs_agent.jobs import JobSync, workload_id
from udcs_agent.winplat import firewall as fw
from udcs_agent.workloads.manager import WorkloadManager, WorkloadSpec
from udcs_shared.jobs import (
    GangInfo,
    JobAssignment,
    JobSpec,
    JobSyncResponse,
    NodeJobCapacity,
    PackageRunLimits,
)
from udcs_shared.protection import ProtectionLevel, ProtectionPolicy

win = pytest.mark.skipif(sys.platform != "win32", reason="Windows job objects / AppContainer")
POLICY = ProtectionPolicy()
SCOPE = "a1b2c3d4"
OWN = "10.1.2.4"
GROUP = uuid.UUID("00000000-0000-4000-8000-0000000000aa")
SID_A = "S-1-15-2-1-2-3-4-5-6-7"
SID_B = "S-1-15-2-7-6-5-4-3-2-1"
LIMITS = PackageRunLimits(
    max_runtime_seconds=60,
    max_output_bytes=1000,
    max_output_files=10,
    max_output_entries=10,
    max_output_depth=4,
)


# -- fakes ----------------------------------------------------------------------------------


class FakeBackend:
    def __init__(self):
        self.ops: list[tuple] = []  # (op, job, attempt-or-keep)
        self.fail_apply = False
        self.status_wire = {
            "profiles": [
                {
                    "name": n,
                    "enabled": "True",
                    "allow_local_rules": "True",
                    "default_inbound": "Block",
                }
                for n in ("Domain", "Private", "Public")
            ],
            "service": "Running",
            "addresses": [{"ip": OWN, "category": "Private"}],
            "dynamic_tcp": {"start": 49152, "count": 16384},
            "language_mode": "FullLanguage",
            "ps_version": "5.1",
        }

    def status(self):
        self.ops.append(("status",))
        return fw.FirewallStatus.from_wire(copy.deepcopy(self.status_wire))

    def verify(self, rules):
        self.ops.append(("verify",))

    def apply(self, rules, *, protected=None, timeout=None):
        m = fw.RULE_NAME_RE.match(rules[0].name)
        self.ops.append(("apply", m["job"], int(m["attempt"])))
        if self.fail_apply:
            raise GangNetworkError("read-back mismatch")

    def remove_job(self, scope, job_id, keep_attempt=None, *, only_attempt=None, timeout=None):
        self.ops.append(("remove_job", job_id, keep_attempt, only_attempt))
        return []

    def sweep(self, scope):
        self.ops.append(("sweep",))
        return []

    def of(self, op):
        return [o for o in self.ops if o[0] == op]


class FakeIsolation:
    scope = SCOPE

    @staticmethod
    def package_sid(wid):
        return SID_A


def _real_network(backend):
    return GangNetwork(
        isolation=FakeIsolation(),
        backend=backend,
        scope=SCOPE,
        peer_networks=["10.0.0.0/8"],
        local_addresses=lambda: [ipaddress.ip_address(OWN)],
    )


@pytest.fixture
def net(monkeypatch):
    monkeypatch.setattr(gang_network, "GANG_NETWORK_ENABLED", True)
    monkeypatch.setattr(agent_jobs, "user_code_offered", lambda isolation: True)
    backend = FakeBackend()
    network = _real_network(backend)
    network.startup_sweep()
    backend.ops.clear()
    return network, backend


def _gang(attempt=3):
    return GangInfo(
        group_id=GROUP,
        gang_attempt=attempt,
        rank=1,
        world_size=2,
        master_addr="10.1.2.3",
        master_port=29500,
        my_port=29501,
        peers=["10.1.2.3", OWN],
    )


def _view():
    return AdmissionView(
        level=ProtectionLevel.OPEN,
        reasons=frozenset(),
        maintenance=False,
        envelope=POLICY.envelopes[ProtectionLevel.OPEN],
        memory_total_bytes=16 * 2**30,
        udcs_memory_bytes=0,
    )


def _sync(tmp_path, snapshot, network):
    return JobSync(
        tmp_path,
        snapshot=lambda prefix: {k: v for k, v in snapshot.items() if k.startswith(prefix)},
        admission=_view,
        has_gpu=False,
        isolation="appcontainer",
        network=network,
    )


def _response(assignments=(), cancel=(), acknowledged=()):
    return JobSyncResponse(
        assignments=list(assignments),
        cancel=list(cancel),
        acknowledged=list(acknowledged),
        lease_seconds=60,
    )


def _requests(tmp_path):
    folder = tmp_path / "workloads" / "requests"
    return [json.loads(p.read_text()) for p in sorted(folder.glob("*.json"), key=lambda p: p.name)]


def _entry(tmp_path, gang_attempt=3, attempt=1):
    return {
        "attempt": attempt,
        "spec": JobSpec(
            kind="cpu", total_units=1, package="a" * 64, limits=LIMITS, task_index=1, task_count=2
        ).model_dump(mode="json"),
        "package": "a" * 64,
        "phase": "ready",
        "gang": _gang(gang_attempt).model_dump(mode="json"),
        "run": {
            "root": str(tmp_path / "run"),
            "entry": "main.py",
            "args": [],
            "import_paths": [],
            "read_only": [],
        },
    }


def _start(sync, tmp_path, **kw):
    job_id = str(uuid.uuid4())
    entry = _entry(tmp_path, **kw)
    sync._assignments[job_id] = entry
    sync._queue_add(job_id, entry)
    return job_id, entry


def _drain(sync, times=3):
    for _ in range(times):
        sync.build_request()
        if sync._network is not None:
            sync._network.work_once()  # the worker thread's cycle (removals, re-verification)


def _removals(backend, job_id):
    """Whole-job removals (prepare itself prunes other attempts with a keep_attempt)."""
    return [o for o in backend.of("remove_job") if o[1] == job_id and o[2] is None]


# -- unit 7: JobSync paths ------------------------------------------------------------------


def test_a_package_rank_is_prepared_before_its_add_and_marked_gang_network(tmp_path, net):
    network, backend = net
    sync = _sync(tmp_path, {}, network)
    job_id, _ = _start(sync, tmp_path)
    assert len(backend.of("apply")) == 1
    [add] = _requests(tmp_path)
    assert add["spec"]["gang_network"] is True
    assert network.grant(workload_id(uuid.UUID(job_id)), 3) is not None


def test_the_prepare_failure_fails_the_rank_as_infrastructure_with_no_add(tmp_path, net):
    network, backend = net
    backend.fail_apply = True
    sync = _sync(tmp_path, {}, network)
    job_id, entry = _start(sync, tmp_path)
    assert entry["phase"] == "failed" and entry["failure"] == "infrastructure"
    assert not (tmp_path / "workloads" / "requests").exists()
    _drain(sync)
    assert _removals(backend, job_id) == [], "still held: nothing is removed yet"
    sync.apply(_response(acknowledged=[uuid.UUID(job_id)]))
    _drain(sync)
    assert len(_removals(backend, job_id)) == 1  # whatever it left is cleaned up, once


def test_without_a_network_object_a_package_rank_fails_closed(tmp_path):
    sync = _sync(tmp_path, {}, None)
    _, entry = _start(sync, tmp_path)
    assert entry["phase"] == "failed" and entry["failure"] == "infrastructure"
    assert not (tmp_path / "workloads" / "requests").exists()


def _end_by_completion(sync, snapshot, job_id, entry):
    snapshot[workload_id(uuid.UUID(job_id))] = {
        "state": "completed",
        "has_process": True,
        "units_done": 1,
    }


def _end_by_cancel(sync, snapshot, job_id, entry):
    sync.apply(_response(cancel=[uuid.UUID(job_id)]))


def _end_by_ack(sync, snapshot, job_id, entry):
    sync.apply(_response(acknowledged=[uuid.UUID(job_id)]))


def _end_by_newer_attempt(sync, snapshot, job_id, entry):
    newer = JobAssignment(
        job_id=uuid.UUID(job_id),
        attempt=2,
        spec=JobSpec(
            kind="cpu", total_units=1, package="a" * 64, limits=LIMITS, task_index=1, task_count=2
        ),
        gang=_gang(4),
    )
    sync.apply(_response([newer]))


def _end_by_fail_package(sync, snapshot, job_id, entry):
    sync._fail_package(job_id, entry, "boom", agent_jobs.FailureKind.INFRASTRUCTURE)


ENDS = {
    "completed": _end_by_completion,
    "cancel": _end_by_cancel,
    "ack": _end_by_ack,
    "newer-attempt": _end_by_newer_attempt,
    "fail-package": _end_by_fail_package,
}


@pytest.mark.parametrize("how", sorted(ENDS))
def test_every_end_path_leads_to_exactly_one_eventual_removal(tmp_path, net, how):
    """Unit 7 (and defect 1: never while a process may still exist)."""
    network, backend = net
    snapshot: dict = {}
    sync = _sync(tmp_path, snapshot, network)
    job_id, entry = _start(sync, tmp_path)
    wid = workload_id(uuid.UUID(job_id))
    snapshot[wid] = {"state": "running", "has_process": True}
    ENDS[how](sync, snapshot, job_id, entry)
    _drain(sync)
    assert _removals(backend, job_id) == [], "removed while a process still exists"
    snapshot[wid] = {"state": "failed", "has_process": False}
    _drain(sync)
    if how in ("completed", "fail-package"):  # the job stays held until the controller acks
        assert _removals(backend, job_id) == []
        sync.apply(_response(acknowledged=[uuid.UUID(job_id)]))
        _drain(sync)
    if how == "newer-attempt":
        # the job is held again under the new attempt: nothing may delete attempt 4's rules
        assert all(o[2] == 4 for o in _removals(backend, job_id))
    else:
        assert len(_removals(backend, job_id)) == 1
    assert network.grant(wid, 3) is None  # the old attempt can no longer be granted


def test_catalog_ranks_never_prepare_and_non_gang_jobs_never_touch_the_backend(tmp_path, net):
    network, backend = net
    sync = _sync(tmp_path, {}, network)
    catalog = JobAssignment(
        job_id=uuid.uuid4(),
        attempt=1,
        spec=JobSpec(kind="cpu", total_units=10, task_index=1, task_count=2),
        gang=_gang(),
    )
    plain = JobAssignment(job_id=uuid.uuid4(), attempt=1, spec=JobSpec(kind="cpu", total_units=5))
    sync.apply(_response([catalog, plain]))
    sync.apply(_response(cancel=[catalog.job_id], acknowledged=[plain.job_id]))
    _drain(sync)
    assert backend.of("apply") == [] and backend.of("remove_job") == []
    for request in _requests(tmp_path):
        assert not (request.get("spec") or {}).get("gang_network")


# -- unit 11: the capacity flag -----------------------------------------------------------------


def _capacity(tmp_path, monkeypatch, *, enabled=True, offered=True, network="real", ready=True):
    monkeypatch.setattr(gang_network, "GANG_NETWORK_ENABLED", enabled)
    monkeypatch.setattr(agent_jobs, "user_code_offered", lambda isolation: offered)
    backend = FakeBackend()
    if not ready:
        backend.status_wire["service"] = "Stopped"
    real = _real_network(backend)
    real.startup_sweep()
    return _sync(tmp_path, {}, real if network == "real" else None).build_request().capacity


def test_the_capacity_flag_is_true_only_when_everything_holds(tmp_path, monkeypatch):
    on = _capacity(tmp_path, monkeypatch)
    assert on.accept and on.user_code and on.gang_network is True
    assert on.model_dump(mode="json")["gang_network"] is True


@pytest.mark.parametrize(
    "change",
    [{"enabled": False}, {"offered": False}, {"network": None}, {"ready": False}],
    ids=["disabled", "user-code-not-offered", "no-network-object", "not-ready"],
)
def test_the_capacity_flag_is_false_and_omitted_otherwise(tmp_path, monkeypatch, change):
    assert _capacity(tmp_path, monkeypatch).gang_network is True  # control
    off = _capacity(tmp_path, monkeypatch, **change)
    assert off.gang_network is False
    assert "gang_network" not in off.model_dump(mode="json")
    assert "gang_network" not in off.model_dump_json()


def test_a_capacity_without_the_flag_serialises_exactly_as_before_m6c():
    capacity = NodeJobCapacity(accept=True, slots=1, kinds=["cpu"], memory_available_mb=10)
    assert capacity.model_dump(mode="json") == {
        "accept": True,
        "slots": 1,
        "kinds": ["cpu"],
        "memory_available_mb": 10,
        "reason": "",
        "user_code": False,
        "python": None,
        "platform": None,
    }
    flagged = NodeJobCapacity(
        accept=True, slots=1, kinds=[], memory_available_mb=1, gang_network=True
    )
    assert flagged.model_dump(mode="json")["gang_network"] is True


# -- unit 10: WorkloadSpec ----------------------------------------------------------------------

GANG_FIELDS = dict(
    gang_rank=1,
    gang_world_size=2,
    gang_master_addr="10.1.2.3",
    gang_master_port=29500,
    gang_port=29501,
    gang_attempt=3,
)


def _package_spec(**kw):
    base = dict(
        id="job-a", kind="cpu", isolation="appcontainer", package_root="C:/x", entry="main.py"
    )
    return WorkloadSpec(**{**base, **GANG_FIELDS, **kw})


def test_gang_network_defaults_off_and_is_valid_for_a_complete_package_gang():
    assert WorkloadSpec(id="job-a", kind="cpu").gang_network is False
    assert _package_spec(gang_network=True).gang_network is True


@pytest.mark.parametrize(
    "bad",
    [
        {"package_root": ""},  # a catalog workload
        {"isolation": "host"},
        {"gang_rank": None},
        {"gang_world_size": None},
        {"gang_master_addr": None},
        {"gang_master_port": None},
        {"gang_port": None},
        {"gang_attempt": None},
    ],
)
def test_gang_network_is_refused_unless_the_spec_is_a_complete_appcontainer_package(bad):
    with pytest.raises(ValueError):
        _package_spec(gang_network=True, **bad)


def test_a_registry_written_before_m6c_loads_and_a_gang_network_spec_round_trips(tmp_path):
    root = tmp_path / "workloads"
    root.mkdir()
    old = dataclasses.asdict(_package_spec())
    old.pop("gang_network")
    (root / "registry.json").write_text(
        json.dumps({"workloads": [{"spec": old, "state": "waiting"}]}), encoding="utf-8"
    )
    manager = WorkloadManager(tmp_path)
    assert manager._records["job-a"].spec.gang_network is False
    manager.add(_package_spec(id="job-b", gang_network=True))
    again = WorkloadManager(tmp_path)
    assert again._records["job-b"].spec.gang_network is True
    assert again._records["job-a"].spec.gang_network is False


# -- unit 8: the grant gate in the manager (Windows: a real job object is created) ----------------


class FakeNet:
    def __init__(self, grant=None):
        self.grant_value, self.asked = grant, []

    def grant(self, wid, attempt):
        self.asked.append((wid, attempt))
        return self.grant_value


class FakeProc:
    pid = 4242
    handle = 0

    def exit_code(self):
        return None

    def wait(self, seconds):
        return None

    def close(self):
        pass


class FakeIso:
    def __init__(self):
        self.launches: list[dict] = []
        self.children: list = []

    def launch_package(self, *args, **kwargs):
        import subprocess

        self.launches.append(kwargs)
        # A real process in the job object: has_process is read from the OS now.
        child = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(60)"], stdout=subprocess.DEVNULL
        )
        self.children.append(child)
        args[1].assign(int(child._handle))  # type: ignore[attr-defined]
        return FakeProc()

    def sweep_orphans(self, known):
        return []

    def release(self, *a, **k):
        pass


def _manager(tmp_path, iso, network, clock):
    return WorkloadManager(
        tmp_path, isolation=iso, network=network, clock=clock, restart_backoff_seconds=0.1
    )


def _tick(manager):
    from udcs_agent.governor.classifier import Assessment

    level = ProtectionLevel.OPEN
    manager.enforce(POLICY.envelopes[level], Assessment(level, ()), POLICY, 16 * 2**30)


def _stage(tmp_path):
    root = tmp_path / "pkg"
    for name in ("src", "out", "logs", "tmp", "state"):
        (root / name).mkdir(parents=True, exist_ok=True)
    return root


@win
@pytest.mark.parametrize("network", ["none", "refusing"])
def test_gang_network_without_a_grant_ends_as_network_unconfined_after_one_start(tmp_path, network):
    clock = SimpleNamespace(t=0.0)
    fake = None if network == "none" else FakeNet(None)
    iso = FakeIso()
    manager = _manager(tmp_path, iso, fake, lambda: clock.t)
    manager.add(_package_spec(package_root=str(_stage(tmp_path)), gang_network=True))
    try:
        for _ in range(4):
            _tick(manager)
            clock.t += 100  # far past any restart backoff: a retry would show here
        item = manager.job_snapshot("job-")["job-a"]
    finally:
        manager.shutdown()
    assert item["state"] == "failed" and item["outcome"] == "network_unconfined"
    assert iso.launches == [], "launch_package must never be called without a grant"
    if fake is not None:
        assert fake.asked == [("job-a", 3)], "asked once, for this workload and attempt"
    assert item["has_process"] is False


@win
def test_with_a_grant_launch_package_receives_exactly_that_grant(tmp_path):
    grant = SimpleNamespace(package_sid=SID_A, attempt=3, workload_id="job-a")
    iso, clock = FakeIso(), SimpleNamespace(t=0.0)
    manager = _manager(tmp_path, iso, FakeNet(grant), lambda: clock.t)
    manager.add(_package_spec(package_root=str(_stage(tmp_path)), gang_network=True))
    try:
        _tick(manager)
        item = manager.job_snapshot("job-")["job-a"]
    finally:
        manager.shutdown()
    assert [k.get("network_grant") for k in iso.launches] == [grant]
    assert item["state"] == "running" and item["has_process"] is True


@win
def test_a_non_gang_package_never_asks_for_a_grant_and_launches_without_one(tmp_path):
    fake, iso, clock = FakeNet(SimpleNamespace()), FakeIso(), SimpleNamespace(t=0.0)
    manager = _manager(tmp_path, iso, fake, lambda: clock.t)
    manager.add(
        WorkloadSpec(
            id="job-p",
            kind="cpu",
            isolation="appcontainer",
            package_root=str(_stage(tmp_path)),
            entry="main.py",
        )
    )
    try:
        _tick(manager)
    finally:
        manager.shutdown()
    assert fake.asked == []
    assert [k.get("network_grant") for k in iso.launches] == [None]


@win
def test_a_tree_that_survived_keeps_has_process_and_a_running_job_lists_its_pids(tmp_path):
    iso, clock = FakeIso(), SimpleNamespace(t=0.0)
    manager = _manager(tmp_path, iso, None, lambda: clock.t)
    manager.add(_package_spec(id="job-x", package_root=str(_stage(tmp_path))))
    try:
        _tick(manager)
        item = manager.job_snapshot("job-")["job-x"]
        assert item["has_process"] is True and item["process_ids"]
    finally:
        manager.shutdown()
    manager._records["job-x"].outcome = "tree_survived"
    survived = manager.job_snapshot("job-")["job-x"]
    assert survived["has_process"] is True and survived["process_ids"] == []


@win
def test_has_process_is_true_only_while_a_process_exists(tmp_path):
    iso, clock = FakeIso(), SimpleNamespace(t=0.0)
    manager = _manager(tmp_path, iso, None, lambda: clock.t)
    manager.add(WorkloadSpec(id="job-w", kind="cpu"))
    assert manager.job_snapshot("job-")["job-w"]["has_process"] is False  # waiting
    manager.add(_package_spec(id="job-x", package_root=str(_stage(tmp_path))))
    try:
        _tick(manager)
        assert manager.job_snapshot("job-")["job-x"]["has_process"] is True
    finally:
        manager.shutdown()
    assert manager.job_snapshot("job-")["job-x"]["has_process"] is False


# -- unit 8 / 9: isolation (Windows) --------------------------------------------------------------


@win
def test_a_non_gang_sandbox_equals_its_pre_m6c_value():
    from udcs_agent.winplat import appcontainer as ac
    from udcs_agent.workloads.isolation import AppContainerIsolation

    cap = "S-1-15-3-1024-1-2-3-4-5-6-7"
    before = ac.SandboxSpec(SID_A, (cap, ac.capability_sid(ac.REGISTRY_READ_CAPABILITY)), lpac=True)
    assert AppContainerIsolation.sandbox(SID_A, cap) == before
    assert AppContainerIsolation.sandbox(SID_A, cap, network=False) == before


@win
def test_a_gang_sandbox_adds_exactly_the_gang_capabilities_and_never_internet_ones():
    from udcs_agent.winplat import appcontainer as ac
    from udcs_agent.workloads.isolation import AppContainerIsolation

    cap = "S-1-15-3-1024-1-2-3-4-5-6-7"
    base = AppContainerIsolation.sandbox(SID_A, cap)
    gang = AppContainerIsolation.sandbox(SID_A, cap, network=True)
    extra = set(gang.capability_sids) - set(base.capability_sids)
    assert extra == {ac.capability_sid(n) for n in GANG_CAPABILITIES}
    assert set(base.capability_sids) <= set(gang.capability_sids) and gang.lpac is True
    for name in ("internetClient", "internetClientServer"):
        assert ac.capability_sid(name) not in gang.capability_sids


def test_gang_capabilities_are_a_subset_of_private_network_client_server():
    assert set(GANG_CAPABILITIES) and set(GANG_CAPABILITIES) <= {"privateNetworkClientServer"}


def test_no_production_string_names_an_internet_capability():
    """Unit 9 (static): no string constant (docstrings excluded) mentions internetClient*."""
    root = Path(agent_jobs.__file__).parent
    hits = []
    for path in root.rglob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        docs = {
            id(n.body[0].value)
            for n in ast.walk(tree)
            if isinstance(n, ast.Module | ast.FunctionDef | ast.ClassDef | ast.AsyncFunctionDef)
            and n.body
            and isinstance(n.body[0], ast.Expr)
            and isinstance(n.body[0].value, ast.Constant)
        }
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Constant)
                and isinstance(node.value, str)
                and id(node) not in docs
                and re.search(r"internetclient", node.value, re.I)
            ):
                hits.append(f"{path.name}:{node.lineno}")
    assert hits == []


@win
def test_derive_package_sid_creates_no_profile_and_matches_the_real_one():
    from udcs_agent.winplat import appcontainer as ac

    name = "udcs.m6ctest." + uuid.uuid4().hex[:12]
    derived = ac.derive_package_sid(name)
    assert re.fullmatch(r"S-1-15-2(-\d{1,10}){7}", derived)
    assert ac.derive_package_sid(name) == derived
    assert ac.list_profiles(name) == [], "deriving a SID must not create the profile"
    try:
        assert ac.ensure_profile(name) == derived
    finally:
        ac.delete_profile(name)


def _patched_launch(monkeypatch, tmp_path, container_sid):
    from udcs_agent.winplat import appcontainer as ac
    from udcs_agent.workloads.isolation import AppContainerIsolation

    launched = []
    iso = AppContainerIsolation(tmp_path / "data")
    iso.ensure_runtime = lambda: "S-1-15-3-1024-1-2-3-4-5-6-7"
    iso.package_sid = lambda wid: container_sid  # the container's SID (derivation is real)
    monkeypatch.setattr(ac, "ensure_profile", lambda name: container_sid)
    monkeypatch.setattr(ac, "grant", lambda *a, **k: None)
    monkeypatch.setattr(ac, "current_user_sid", lambda: "S-1-5-21-1-2-3-1000")
    monkeypatch.setattr(ac, "set_ui_restrictions", lambda job: None)
    monkeypatch.setattr(ac, "workload_desktop", lambda cap: "desk")
    monkeypatch.setattr(
        ac, "launch_in_appcontainer", lambda argv, job, sandbox, **k: launched.append(sandbox)
    )
    return iso, launched


def _launch(iso, tmp_path, grant):
    root = tmp_path / "root"
    root.mkdir(exist_ok=True)
    return iso.launch_package(
        "job-a",
        object(),
        root,
        entry=root / "main.py",
        args=[],
        import_paths=[],
        read_only=(),
        writable=(),
        network_grant=grant,
    )


def _grant(sid, attempt=3):
    fields = {f.name for f in dataclasses.fields(gang_network.NetworkGrant)}
    values = {"workload_id": "job-a", "attempt": attempt, "package_sid": sid}
    return gang_network.NetworkGrant(**{k: v for k, v in values.items() if k in fields})


@win
def test_a_grant_for_another_container_is_refused_and_nothing_is_launched(monkeypatch, tmp_path):
    from udcs_agent.workloads.isolation import IsolationUnavailable, NetworkUnconfined

    iso, launched = _patched_launch(monkeypatch, tmp_path, SID_A)
    with pytest.raises(NetworkUnconfined) as caught:
        _launch(iso, tmp_path, _grant(SID_B))
    assert isinstance(caught.value, IsolationUnavailable) and launched == []


@win
def test_a_matching_grant_adds_the_gang_capabilities_and_no_grant_adds_none(monkeypatch, tmp_path):
    from udcs_agent.winplat import appcontainer as ac

    iso, launched = _patched_launch(monkeypatch, tmp_path, SID_A)
    _launch(iso, tmp_path, None)
    _launch(iso, tmp_path, _grant(SID_A))
    plain, gang = launched
    assert set(gang.capability_sids) - set(plain.capability_sids) == {
        ac.capability_sid(n) for n in GANG_CAPABILITIES
    }
