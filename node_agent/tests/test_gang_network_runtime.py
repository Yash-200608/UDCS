# ruff: noqa: RUF059
"""M6c review fixes for `gang_network.GangNetwork`: the unregister-before-firewall race (M1),
runtime re-verification (M2), firewall work off the heartbeat thread (L7), the narrow
default peer policy (M3), eligible categories (L1) and the per-sync PowerShell budget.

A real PowerShellFirewall sits behind a scripted runner where the firewall's own behaviour
matters (the race); a scripted backend is used elsewhere.
"""

from __future__ import annotations

import copy
import ipaddress
import json
import uuid

import pytest

from udcs_agent import gang_network
from udcs_agent.gang_network import GangNetwork, GangNetworkError
from udcs_agent.jobs import JobSync, workload_id
from udcs_agent.winplat import firewall as fw
from udcs_shared.jobs import GangInfo

SCOPE = "a1b2c3d4"
OWN = "10.1.2.4"
GROUP = uuid.UUID("00000000-0000-4000-8000-0000000000aa")
SID = "S-1-15-2-1-2-3-4-5-6-7"


def wire_status(category="Private", own=OWN, prefix=24, inbound="Block"):
    return {
        "profiles": [
            {"name": n, "enabled": "True", "allow_local_rules": "True", "default_inbound": inbound}
            for n in ("Domain", "Private", "Public")
        ],
        "service": "Running",
        "addresses": [{"ip": own, "category": category, "prefix": prefix}],
        "dynamic_tcp": {"start": 49152, "count": 16384},
        "language_mode": "FullLanguage",
        "ps_version": "5.1",
    }


class Isolation:
    scope = SCOPE

    @staticmethod
    def package_sid(wid):
        return SID


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


def gang(attempt=1, own=OWN, other="10.1.2.3", rank=1):
    peers = [other, own] if rank == 1 else [own, other]
    return GangInfo(
        group_id=GROUP,
        gang_attempt=attempt,
        rank=rank,
        world_size=2,
        master_addr=peers[0],
        master_port=29500,
        my_port=29501,
        peers=peers,
    )


def job():
    j = str(uuid.uuid4())
    return j, workload_id(uuid.UUID(j))


class Runner:
    """A scripted PowerShell: keeps the rules it was asked to apply and can be told to lie."""

    def __init__(self, status=None):
        self.status = status or wire_status()
        self.requests: list[dict] = []
        self.rules: dict[str, list[dict]] = {}  # "job:attempt" -> wire rules
        self.hook = None
        self.mutate_apply = None  # fn(rules) -> rules read back after apply
        self.mutate_read = None
        self.fail = {}  # op -> RunnerResult to return once
        self.timeouts: list[tuple[str, float]] = []

    def __call__(self, argv, env, timeout):
        request = json.loads(env[fw.REQUEST_VARIABLE])
        self.requests.append(request)
        self.timeouts.append((request["op"], timeout))
        if self.hook is not None:
            self.hook(request)
        op = request["op"]
        if op in self.fail:
            return self.fail.pop(op)
        reply = {"ok": True}
        key = f"{request.get('job_id')}:{request.get('attempt')}"
        if op == "status":
            reply["status"] = copy.deepcopy(self.status)
        elif op == "apply":
            self.rules[key] = request["rules"]
            reply["rules"] = (self.mutate_apply or (lambda r: r))(copy.deepcopy(request["rules"]))
        elif op == "read":
            stored = copy.deepcopy(self.rules.get(key, []))
            reply["rules"] = (self.mutate_read or (lambda r: r))(stored)
        else:
            reply["removed"] = []
        return fw.RunnerResult(returncode=0, stdout=json.dumps(reply).encode())

    def ops(self):
        return [r["op"] for r in self.requests]


def make(monkeypatch, runner=None, *, peers="explicit", clock=None, **kw):
    monkeypatch.setattr(gang_network, "GANG_NETWORK_ENABLED", True)
    runner = runner or Runner()
    clock = clock or Clock()
    explicit = ["10.0.0.0/8"] if peers == "explicit" else peers
    net = GangNetwork(
        Isolation(),
        fw.PowerShellFirewall(runner),
        SCOPE,
        explicit,
        local_addresses=lambda: [ipaddress.ip_address(OWN)],
        clock=clock,
        **kw,
    )
    net.startup_sweep()
    return net, runner, clock


# -- M1: unregister before any firewall call -----------------------------------------------------


def test_a_second_prepares_failing_apply_runs_with_the_rank_already_unregistered(monkeypatch):
    net, runner, _ = make(monkeypatch)
    j, wid = job()
    net.prepare(j, gang(), wid)
    assert net.grant(wid, 1) is not None
    seen = []

    def watch(request):
        if request["op"] in ("apply", "remove_job"):
            seen.append((request["op"], net.grant(wid, 1)))

    runner.hook = watch
    runner.mutate_apply = lambda rules: rules[:-1]  # the read-back lacks a rule: apply fails
    with pytest.raises(GangNetworkError):
        net.prepare(j, gang(attempt=2), wid)  # a registered attempt is only verified (N3)
    assert seen and all(grant is None for _, grant in seen), seen
    assert net.grant(wid, 1) is None


def test_prepare_of_an_already_registered_attempt_only_verifies(monkeypatch):
    net, runner, _ = make(monkeypatch)
    j, wid = job()
    net.prepare(j, gang(), wid)
    before = len(runner.requests)
    net.prepare(j, gang(), wid)
    assert runner.ops()[before:] == ["read"]
    assert net.grant(wid, 1) is not None
    runner.mutate_read = lambda rules: rules[:-1]
    before = len(runner.requests)
    with pytest.raises(GangNetworkError):
        net.prepare(j, gang(), wid)
    assert runner.ops()[before:] == ["read"]  # still never applied or removed
    assert net.grant(wid, 1) is None


def test_a_failed_apply_never_removes_the_rules_of_a_granted_attempt(monkeypatch):
    """N3: the grant was handed out, the registration is gone (revoked), the same attempt is
    prepared again and its apply fails: the rules the granted workload runs under stay."""
    net, runner, _ = make(monkeypatch)
    j, wid = job()
    net.prepare(j, gang(), wid)
    assert net.grant(wid, 1) is not None
    runner.mutate_read = lambda rules: rules[:-1]
    net.refresh()  # revokes the registration
    runner.mutate_read = None
    net.refresh()  # ready again
    assert net.grant(wid, 1) is None and net.ready()
    runner.mutate_apply = lambda rules: rules[:-1]
    before = len(runner.requests)
    with pytest.raises(GangNetworkError):
        net.prepare(j, gang(), wid)
    ops = runner.ops()[before:]
    assert "apply" in ops and "remove_job" not in ops
    net.release(j)
    assert net._attempt_registered(j, 1) is False  # a released attempt is no longer protected


def test_the_firewalls_failure_cleanup_never_runs_for_a_registered_attempt(monkeypatch):
    """Second layer: even if a registration appears meanwhile, the cleanup is skipped."""
    net, runner, _ = make(monkeypatch)
    j, wid = job()
    net.prepare(j, gang(), wid)
    assert net._attempt_registered(j, 1) is True
    assert net._attempt_registered(j, 2) is False
    assert net._attempt_registered(str(uuid.uuid4()), 1) is False


# -- M2: runtime re-verification ----------------------------------------------------------------


def registered(monkeypatch, **kw):
    terminated: list[str] = []
    net, runner, clock = make(monkeypatch, terminate=terminated.append, **kw)
    j, wid = job()
    net.prepare(j, gang(), wid)
    return net, runner, clock, j, wid, terminated


def test_a_healthy_registered_rank_stays_registered_across_checks(monkeypatch):
    net, runner, clock, j, wid, terminated = registered(monkeypatch)
    for _ in range(3):
        clock.t += 130
        net.work_once()
    assert net.grant(wid, 1) is not None and terminated == []
    assert runner.ops().count("read") == 3 and net.take_revoked() == {}


def test_nothing_is_re_read_before_two_minutes(monkeypatch):
    net, runner, clock, j, wid, _ = registered(monkeypatch)
    clock.t += 60
    net.work_once()
    assert "read" not in runner.ops()


def test_a_rule_that_stops_matching_revokes_terminates_and_stops_advertising(monkeypatch):
    net, runner, clock, j, wid, terminated = registered(monkeypatch)
    assert net.ready() is True
    runner.mutate_read = lambda rules: rules[:-1]
    clock.t += 130
    net.work_once()
    assert net.grant(wid, 1) is None
    assert terminated == [wid]
    assert list(net.take_revoked()) == [j]
    assert net.ready() is False
    assert net.take_revoked() == {}, "taken once"


def test_a_firewall_that_can_no_longer_confine_revokes_every_rank(monkeypatch):
    net, runner, clock, j, wid, terminated = registered(monkeypatch)
    j2, wid2 = job()
    net.prepare(j2, gang(own=OWN), wid2)
    runner.status = wire_status(inbound="Allow")
    clock.t += 130
    net.work_once()
    assert net.grant(wid, 1) is None and net.grant(wid2, 1) is None
    assert sorted(terminated) == sorted([wid, wid2]) and net.ready() is False


def test_one_unreadable_check_is_tolerated_two_in_a_row_revoke(monkeypatch):
    net, runner, clock, j, wid, terminated = registered(monkeypatch)
    runner.fail["read"] = fw.RunnerResult(returncode=None, timed_out=True)
    clock.t += 130
    net.work_once()
    assert net.grant(wid, 1) is not None and terminated == []
    runner.fail["read"] = fw.RunnerResult(returncode=None, timed_out=True)
    clock.t += 130
    net.work_once()
    assert net.grant(wid, 1) is None and terminated == [wid]


def test_a_good_check_resets_the_unreadable_count(monkeypatch):
    net, runner, clock, j, wid, terminated = registered(monkeypatch)
    for _ in range(3):
        runner.fail["read"] = fw.RunnerResult(returncode=None, timed_out=True)
        clock.t += 130
        net.work_once()
        clock.t += 130
        net.work_once()  # reads fine
    assert net.grant(wid, 1) is not None and terminated == []


def test_revoking_an_old_registration_never_unregisters_the_newer_one(monkeypatch):
    net, runner, clock, j, wid, terminated = registered(monkeypatch)
    old = list(net._registered.values())
    net.prepare(j, gang(attempt=2), wid)
    net._revoke(old, "stale")
    assert net.grant(wid, 2) is not None and terminated == []


def test_job_sync_fails_a_revoked_rank_as_infrastructure_and_removes_it(tmp_path, monkeypatch):
    monkeypatch.setattr("udcs_agent.jobs.user_code_offered", lambda isolation: True)
    net, runner, clock, j, wid, terminated = registered(monkeypatch)
    from udcs_agent.governor.engine import AdmissionView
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
    sync = JobSync(
        tmp_path,
        snapshot=lambda prefix: {},
        admission=lambda: view,
        has_gpu=False,
        isolation="appcontainer",
        network=net,
    )
    entry = {"attempt": 1, "spec": {}, "package": "a" * 64, "phase": "ready", "gang": {}}
    sync._assignments[j] = entry
    runner.mutate_read = lambda rules: []
    clock.t += 130
    net.work_once()
    sync._revoke_rank(*next(iter(net.take_revoked().items())))
    assert entry["phase"] == "failed" and entry["failure"] == "infrastructure"
    requests = [
        json.loads(p.read_text()) for p in (tmp_path / "workloads" / "requests").glob("*.json")
    ]
    assert [(r["action"], r["id"]) for r in requests] == [("remove", wid)]


# -- L7: capacity never touches PowerShell; the worker does the slow work ------------------------


def test_capacity_and_ready_never_invoke_the_runner(tmp_path, monkeypatch):
    monkeypatch.setattr("udcs_agent.jobs.user_code_offered", lambda isolation: True)
    net, runner, clock = make(monkeypatch)
    from udcs_agent.governor.engine import AdmissionView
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
    sync = JobSync(
        tmp_path,
        snapshot=lambda prefix: {},
        admission=lambda: view,
        has_gpu=False,
        isolation="appcontainer",
        network=net,
    )
    before = len(runner.requests)
    assert sync.capacity().gang_network is True
    clock.t += 700  # past the refresh interval: still no PowerShell on this thread
    assert sync.capacity().gang_network is True
    sync.build_request()
    clock.t += 5000  # a stalled worker: the stale answer is dropped, not refreshed
    assert sync.capacity().gang_network is False
    assert len(runner.requests) == before


def test_the_worker_refreshes_readiness_when_it_is_due(monkeypatch):
    net, runner, clock = make(monkeypatch)
    count = runner.ops().count("status")
    clock.t += 100
    net.work_once()
    assert runner.ops().count("status") == count
    clock.t += 600
    net.work_once()
    assert runner.ops().count("status") == count + 1


def test_a_not_ready_node_is_retried_after_a_minute(monkeypatch):
    runner = Runner(wire_status(inbound="Allow"))
    net, runner, clock = make(monkeypatch, runner)
    assert net.ready() is False
    runner.status = wire_status()
    clock.t += 30
    net.work_once()
    assert net.ready() is False
    clock.t += 40
    net.work_once()
    assert net.ready() is True


def test_the_worker_thread_runs_cycles_and_stops(monkeypatch):
    import threading
    import time

    net, runner, clock = make(monkeypatch)
    j, wid = job()
    net.prepare(j, gang(), wid)
    net.release(j)
    net.start()
    try:
        net.process_pending({}, set())
        deadline = time.monotonic() + 10

        def whole_job_removals():
            return [r for r in runner.requests if r["op"] == "remove_job" and not r["keep_attempt"]]

        while not whole_job_removals() and time.monotonic() < deadline:
            time.sleep(0.05)
        assert len(whole_job_removals()) == 1
    finally:
        net.stop()
    assert not any(t.name == "udcs-gang-firewall" and t.is_alive() for t in threading.enumerate())


def test_process_pending_makes_no_firewall_call(monkeypatch):
    net, runner, _ = make(monkeypatch)
    j, wid = job()
    net.prepare(j, gang(), wid)
    net.release(j)
    count = len(runner.requests)
    net.process_pending({}, set())
    assert len(runner.requests) == count


# -- per-sync PowerShell budget --------------------------------------------------------------------


def test_prepare_fails_closed_when_the_sync_budget_is_spent(monkeypatch):
    clock = Clock()
    runner = Runner()

    def slow(request):
        if request["op"] == "apply":
            clock.t += 60

    net, runner, clock = make(monkeypatch, runner, clock=clock, sync_budget_seconds=50.0)
    runner.hook = slow
    j, wid = job()
    with pytest.raises(GangNetworkError, match="budget"):
        net.prepare(j, gang(), wid)
    assert net.grant(wid, 1) is None


def test_the_runner_gets_the_remaining_budget_as_its_timeout(monkeypatch):
    """N7: a call must not outlive what is left of the sync's PowerShell budget."""
    clock = Clock()
    net, runner, clock = make(monkeypatch, clock=clock, sync_budget_seconds=90.0)
    runner.hook = lambda request: (
        setattr(clock, "t", clock.t + 70) if (request["op"] == "apply") else None
    )
    runner.timeouts.clear()
    j, wid = job()
    net.prepare(j, gang(), wid)
    timeouts = dict(runner.timeouts)
    assert timeouts["apply"] == 60  # nothing spent yet: the usual limit
    assert timeouts["remove_job"] == pytest.approx(20.0)  # 90 - 70 s left


def test_a_new_sync_gets_a_new_budget(monkeypatch):
    clock = Clock()
    net, runner, clock = make(monkeypatch, clock=clock, sync_budget_seconds=50.0)
    runner.hook = lambda request: setattr(clock, "t", clock.t + 30)
    j, wid = job()
    net.prepare(j, gang(), wid)  # apply 30 s, prune 30 s: the check before the prune passes
    j2, wid2 = job()
    with pytest.raises(GangNetworkError, match="budget"):
        net.prepare(j2, gang(), wid2)  # same sync: 60 s already spent
    net.process_pending({}, set())  # the next sync
    j3, wid3 = job()
    net.prepare(j3, gang(), wid3)
    assert net.grant(wid3, 1) is not None


# -- M3: the default peer policy is this node's own private subnets ------------------------------


def test_the_default_policy_accepts_peers_in_the_own_subnet_only(monkeypatch):
    net, runner, _ = make(monkeypatch, peers=None)
    j, wid = job()
    net.prepare(j, gang(), wid)  # 10.1.2.3 and 10.1.2.4 are in 10.1.2.0/24
    assert net.grant(wid, 1) is not None
    j2, wid2 = job()
    with pytest.raises(GangNetworkError):
        net.prepare(j2, gang(other="10.9.9.9"), wid2)  # private, but not on this subnet
    with pytest.raises(GangNetworkError):
        net.prepare(j2, gang(other="192.168.1.5"), wid2)


@pytest.mark.parametrize("own, prefix", [(OWN, 8), (OWN, 15), ("fd00::4", 48), ("fd00::4", 63)])
def test_a_derived_policy_wider_than_16_or_64_is_not_derived(monkeypatch, own, prefix):
    """N4: a /8 on the NIC must not make 16 million addresses peers; the admin must say so."""
    runner = Runner(wire_status(own=own, prefix=prefix))
    net, runner, _ = make(monkeypatch, runner, peers=None)
    assert net.ready() is False
    j, wid = job()
    with pytest.raises(GangNetworkError):
        net.prepare(j, gang(), wid)
    assert "apply" not in runner.ops()
    assert net._policy_networks(net._status) == []


@pytest.mark.parametrize("own, prefix", [(OWN, 16), ("fd00::4", 64)])
def test_a_derived_policy_at_the_limit_is_still_derived(monkeypatch, own, prefix):
    net, runner, _ = make(monkeypatch, Runner(wire_status(own=own, prefix=prefix)), peers=None)
    assert net.ready() is True


def test_an_explicit_policy_may_be_wider_than_the_derived_limit(monkeypatch):
    net, runner, _ = make(monkeypatch, Runner(wire_status(prefix=8)))
    assert net.ready() is True


@pytest.mark.parametrize("category", ["Public", "Unknown"])
def test_the_default_policy_has_no_network_on_an_ineligible_interface(monkeypatch, category):
    runner = Runner(wire_status(category=category))
    net, runner, _ = make(monkeypatch, runner, peers=None)
    j, wid = job()
    with pytest.raises(GangNetworkError):
        net.prepare(j, gang(), wid)
    assert "apply" not in runner.ops()


def test_the_default_policy_ignores_a_public_address_range_on_a_private_interface(monkeypatch):
    runner = Runner(wire_status(own="8.8.8.8"))
    net, runner, _ = make(monkeypatch, runner, peers=None)
    assert net._policy_networks(net._status) == []


def test_a_domain_authenticated_interface_is_eligible(monkeypatch):
    runner = Runner(wire_status(category="DomainAuthenticated"))
    net, runner, _ = make(monkeypatch, runner)
    j, wid = job()
    net.prepare(j, gang(), wid)
    assert net.grant(wid, 1) is not None


def test_a_status_without_prefixes_gives_no_default_policy(monkeypatch):
    status = wire_status()
    del status["addresses"][0]["prefix"]
    net, runner, _ = make(monkeypatch, Runner(status), peers=None)
    j, wid = job()
    with pytest.raises(GangNetworkError):
        net.prepare(j, gang(), wid)


@pytest.mark.parametrize(
    "networks", [["8.8.8.0/24"], ["0.0.0.0/0"], ["10.0.0.0/8", "100.64.0.0/10"], [], ["nonsense"]]
)
def test_an_explicit_list_must_be_private_ranges(monkeypatch, networks):
    monkeypatch.setattr(gang_network, "GANG_NETWORK_ENABLED", True)
    with pytest.raises(GangNetworkError):
        GangNetwork(Isolation(), fw.PowerShellFirewall(Runner()), SCOPE, networks)


# -- L1: only Private and DomainAuthenticated ------------------------------------------------------


def test_an_unknown_category_is_refused_even_with_an_explicit_policy(monkeypatch):
    runner = Runner(wire_status(category="Unknown"))
    net, runner, _ = make(monkeypatch, runner)
    assert net.ready() is True  # an Unknown interface alone does not stop the node
    j, wid = job()
    with pytest.raises(GangNetworkError):
        net.prepare(j, gang(), wid)
    assert "apply" not in runner.ops() and net.grant(wid, 1) is None
