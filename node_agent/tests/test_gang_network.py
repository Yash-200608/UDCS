"""M6c, `gang_network.GangNetwork` (docs/design/m6c-gang-network.md, section D and unit tests
2, 4 (scheduled removal), 6, 8 (the grant), 12 (start-up sweep), 13, plus security
invariants 1, 7, 8 and 10).

The firewall backend is a fake that records its calls, so this runs everywhere and starts
no process. Shapes the design leaves open, taken from `winplat/firewall.py` as it exists:
- the backend has `status() -> FirewallStatus`, `apply(rules)`, `remove_job(scope, job_id,
  keep_attempt=None, *, only_attempt=None)` and `sweep(scope)`; the fake reads job, attempt
  and scope out of whatever it is given;
- the node's own addresses are the status addresses (`FirewallStatus.category_of`);
- `NetworkGrant` exposes `package_sid` and `attempt`;
- `snapshot` items for `process_pending` are `{"has_process": bool, ...}` keyed by workload id.
Every "not ready" test first proves the healthy control is ready, so a wrong status shape
cannot make a fail-closed test pass for the wrong reason.
"""

from __future__ import annotations

import copy
import hashlib
import ipaddress
import re
import threading
import uuid

import pytest

from udcs_agent import gang_network
from udcs_agent.gang_network import GangNetwork, GangNetworkError
from udcs_agent.jobs import workload_id
from udcs_agent.winplat import firewall as fw
from udcs_shared.jobs import GangInfo

SCOPE = "a1b2c3d4"
GROUP = uuid.UUID("00000000-0000-4000-8000-0000000000aa")
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
PEER_NETWORKS = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"]
OWN = "10.1.2.4"


# -- fakes -----------------------------------------------------------------------------------


class Call:
    def __init__(self, op, args, kwargs):
        self.op, self.args, self.kwargs = op, args, kwargs
        values = [*args, *kwargs.values()]
        self.job = self.scope = None
        self.attempt = None  # apply: the attempt applied; remove_job: keep_attempt
        self.only = kwargs.get("only_attempt")
        for value in values:
            if isinstance(value, (list, tuple)) and value and hasattr(value[0], "name"):
                match = fw.RULE_NAME_RE.match(value[0].name)  # apply(rules)
                self.scope, self.job = match["scope"], match["job"]
                self.attempt = int(match["attempt"])
        strings = [v for v in values if isinstance(v, str)]
        self.job = self.job or next((v for v in strings if UUID_RE.match(v)), None)
        self.scope = self.scope or next(
            (v for v in strings if re.fullmatch(r"[0-9a-f]{8}", v)), None
        )
        if op == "remove_job":
            ints = [v for v in args if isinstance(v, int) and not isinstance(v, bool)]
            self.attempt = kwargs.get("keep_attempt", ints[0] if ints else None)

    def __repr__(self):
        return f"{self.op}(job={self.job}, attempt={self.attempt}, only={self.only})"


WIRE_STATUS = {
    "profiles": [
        {"name": n, "enabled": "True", "allow_local_rules": "True", "default_inbound": "Block"}
        for n in ("Domain", "Private", "Public")
    ],
    "service": "Running",
    "addresses": [{"ip": OWN, "category": "Private"}],
    "dynamic_tcp": {"start": 49152, "count": 16384},
    "language_mode": "FullLanguage",
    "ps_version": "5.1.26100.1",
}


def good_status(own=OWN):
    wire = copy.deepcopy(WIRE_STATUS)
    wire["addresses"] = [{"ip": own, "category": "Private"}]
    return wire


class FakeBackend:
    def __init__(self, own=OWN):
        self.calls: list[Call] = []
        self.status_wire = good_status(own)
        self.fail: dict[str, list[Exception]] = {}  # op -> exceptions to raise, one per call
        self.lock = threading.Lock()

    def _do(self, op, args, kwargs):
        with self.lock:
            self.calls.append(Call(op, args, kwargs))
            pending = self.fail.get(op)
            if pending:
                raise pending.pop(0)

    def status(self, *args, **kwargs):
        self._do("status", args, kwargs)
        return fw.FirewallStatus.from_wire(copy.deepcopy(self.status_wire))

    def apply(self, *args, **kwargs):
        self._do("apply", args, kwargs)

    def verify(self, *args, **kwargs):
        self._do("verify", args, kwargs)

    def remove_job(self, *args, **kwargs):
        self._do("remove_job", args, kwargs)

    def sweep(self, *args, **kwargs):
        self._do("sweep", args, kwargs)

    def of(self, op):
        return [c for c in self.calls if c.op == op]

    def whole_job_removals(self):
        """remove_job calls that keep no attempt (prepare itself prunes other attempts)."""
        return [c for c in self.of("remove_job") if c.attempt is None]

    def mutations(self):
        return [c for c in self.calls if c.op in ("apply", "remove_job", "sweep")]


class FakeIsolation:
    scope = SCOPE

    @staticmethod
    def package_sid(wid: str) -> str:
        digits = [int(hashlib.sha256(f"{wid}{i}".encode()).hexdigest()[:8], 16) for i in range(7)]
        return "S-1-15-2-" + "-".join(map(str, digits))


def _gang(rank=0, own=OWN, others=("10.1.2.3",), attempt=1, world=None, peers=None):
    if peers is None:
        peers = list(others)
        peers.insert(rank, own)
    return GangInfo(
        group_id=GROUP,
        gang_attempt=attempt,
        rank=rank,
        world_size=world if world is not None else len(peers),
        master_addr=peers[0],
        master_port=29500,
        my_port=29501,
        peers=peers,
    )


def _make(monkeypatch, *, enabled=True, own=OWN, backend=None):
    monkeypatch.setattr(gang_network, "GANG_NETWORK_ENABLED", enabled)
    backend = backend or FakeBackend(own)
    net = GangNetwork(
        isolation=FakeIsolation(),
        backend=backend,
        scope=SCOPE,
        peer_networks=PEER_NETWORKS,
        local_addresses=lambda: [ipaddress.ip_address(own)],  # the node's own addresses
    )
    return net, backend


@pytest.fixture
def made(monkeypatch):
    """An enabled GangNetwork whose start-up sweep has run (the agent's normal state)."""
    net, backend = _make(monkeypatch)
    net.startup_sweep()
    backend.calls.clear()
    return net, backend


def _control(net, backend):
    """A valid gang must still work: the refusal above came from the input, not a dead net."""
    job, wid = _job()
    before = len(backend.of("apply"))
    net.prepare(job, _gang(), wid)
    assert len(backend.of("apply")) == before + 1 and net.grant(wid, 1) is not None


def _job():
    job = str(uuid.uuid4())
    return job, workload_id(uuid.UUID(job))


def _idle(wid, process=False):
    return {wid: {"state": "failed", "has_process": process}}


def _pending(net, snapshot, held):
    """What one sync plus one worker cycle do: record the snapshot, then run the removals."""
    net.process_pending(snapshot, held)
    net.work_once()


# -- the switch (unit 13, invariant 10) --------------------------------------------------------


def test_the_constant_ships_disabled():
    """The gate in the design: only a reviewed change may turn it on (E4, E10, E12, E2/E5)."""
    assert gang_network.GANG_NETWORK_ENABLED is False


def test_disabled_nothing_ever_reaches_the_runner_at_start_or_at_sync(monkeypatch):
    """Unit 13, with the real PowerShellFirewall behind a runner that must never run."""

    class Forbidden:
        calls = 0

        def __call__(self, *args, **kwargs):
            Forbidden.calls += 1
            raise AssertionError("the firewall runner was invoked while gang networking is off")

    monkeypatch.setattr(gang_network, "GANG_NETWORK_ENABLED", False)
    net = GangNetwork(
        isolation=FakeIsolation(),
        backend=fw.PowerShellFirewall(Forbidden()),
        scope=SCOPE,
        peer_networks=PEER_NETWORKS,
    )
    job, wid = _job()
    net.startup_sweep()  # start
    assert net.ready() is False
    with pytest.raises(GangNetworkError):
        net.prepare(job, _gang(), wid)
    assert net.grant(wid, 1) is None
    net.release(job)  # sync paths
    _pending(net, {}, set())
    _pending(net, _idle(wid), set())
    assert Forbidden.calls == 0


def test_disabled_the_backend_is_never_touched_either(monkeypatch):
    net, backend = _make(monkeypatch, enabled=False)
    job, wid = _job()
    net.startup_sweep()
    net.ready()
    with pytest.raises(GangNetworkError):
        net.prepare(job, _gang(), wid)
    net.release(job)
    _pending(net, {}, set())
    assert backend.calls == []


# -- start-up (unit 12, section D.1) ---------------------------------------------------------


def test_startup_sweeps_this_agents_own_scope_once_and_nothing_else(monkeypatch):
    net, backend = _make(monkeypatch)
    net.startup_sweep()
    sweeps = backend.of("sweep")
    assert len(sweeps) == 1 and sweeps[0].scope == SCOPE
    assert backend.of("apply") == [] and backend.of("remove_job") == []


def test_readiness_is_measured_after_the_sweep_and_cached(monkeypatch):
    net, backend = _make(monkeypatch)
    net.startup_sweep()
    assert net.ready() is True
    first = len(backend.of("status"))
    assert net.ready() is True and net.ready() is True
    assert len(backend.of("status")) == first, "ready() must be cached between refreshes"
    ops = [c.op for c in backend.calls]
    assert ops.index("sweep") < ops.index("status")


# -- fail closed (invariant 10) -----------------------------------------------------------------


def _profile(wire, name):
    return next(p for p in wire["profiles"] if p["name"] == name)


NODE_WIDE = {
    "firewall-service-stopped": lambda w: w.update(service="Stopped"),
    "private-profile-disabled": lambda w: _profile(w, "Private").update(enabled="False"),
    "domain-profile-disabled": lambda w: _profile(w, "Domain").update(enabled="False"),
    "public-profile-disabled": lambda w: _profile(w, "Public").update(enabled="False"),
    "local-rules-ignored": lambda w: _profile(w, "Private").update(allow_local_rules="False"),
    "constrained-language": lambda w: w.update(language_mode="ConstrainedLanguage"),
}


@pytest.mark.parametrize("name", sorted(NODE_WIDE))
def test_an_unsafe_firewall_means_not_ready_and_no_rule_is_ever_created(monkeypatch, name):
    control, _ = _make(monkeypatch)
    control.startup_sweep()
    assert control.ready() is True, "the healthy control must be ready"

    backend = FakeBackend()
    NODE_WIDE[name](backend.status_wire)
    net, backend = _make(monkeypatch, backend=backend)
    net.startup_sweep()
    job, wid = _job()
    assert net.ready() is False
    with pytest.raises(GangNetworkError):
        net.prepare(job, _gang(), wid)
    assert backend.of("apply") == []
    assert net.grant(wid, 1) is None


def test_a_public_interface_for_the_gang_address_is_refused(monkeypatch):
    control, _ = _make(monkeypatch)
    control.startup_sweep()
    job, wid = _job()
    control.prepare(job, _gang(), wid)  # the healthy control works

    backend = FakeBackend()
    backend.status_wire["addresses"] = [{"ip": OWN, "category": "Public"}]
    net, backend = _make(monkeypatch, backend=backend)
    net.startup_sweep()
    job, wid = _job()
    with pytest.raises(GangNetworkError):
        net.prepare(job, _gang(), wid)
    assert backend.of("apply") == [] and net.grant(wid, 1) is None


def test_a_failing_status_probe_is_not_ready_and_does_not_raise(monkeypatch):
    backend = FakeBackend()
    backend.fail["status"] = [GangNetworkError("powershell timed out")] * 5
    net, backend = _make(monkeypatch, backend=backend)
    net.startup_sweep()
    assert net.ready() is False
    assert backend.of("apply") == []


# -- unit 2 / invariant 7: peer validation ---------------------------------------------------

BAD_PEER = {
    "loopback-v4": "127.0.0.1",
    "loopback-v6": "::1",
    "unspecified-v4": "0.0.0.0",  # noqa: S104
    "unspecified-v6": "::",
    "multicast-v4": "224.0.0.251",
    "multicast-v6": "ff02::1",
    "broadcast": "255.255.255.255",
    "link-local-v4": "169.254.10.10",
    "link-local-v6": "fe80::1",
    "reserved": "240.0.0.1",
    "public": "8.8.8.8",
    "outside-172-16/12": "172.32.0.1",
    "cgnat": "100.64.0.1",
    "documentation": "192.0.2.1",
}


@pytest.mark.parametrize("name", sorted(BAD_PEER))
def test_a_non_private_or_non_unicast_peer_is_refused(made, name):
    net, backend = made
    job, wid = _job()
    with pytest.raises(GangNetworkError):
        net.prepare(job, _gang(others=(BAD_PEER[name],)), wid)
    assert [c.job for c in backend.of("apply")].count(job) == 0
    assert net.grant(wid, 1) is None
    _control(net, backend)


def test_a_bad_peer_among_many_is_still_refused(made):
    net, backend = made
    peers = [f"10.1.2.{i}" for i in range(1, 16)] + ["127.0.0.1"]
    job, wid = _job()
    with pytest.raises(GangNetworkError):
        net.prepare(job, _gang(peers=peers, own="10.1.2.1"), wid)
    assert backend.of("apply") == []
    _control(net, backend)


def test_duplicate_peers_are_refused(made):
    net, backend = made
    job, wid = _job()
    with pytest.raises(GangNetworkError):
        net.prepare(job, _gang(peers=[OWN, OWN]), wid)
    with pytest.raises(GangNetworkError):
        net.prepare(job, _gang(peers=["10.1.2.3", OWN, "10.1.2.3"]), wid)
    assert backend.of("apply") == []
    _control(net, backend)


@pytest.mark.parametrize(
    "peers, world",
    [(["10.1.2.3", OWN], 3), (["10.1.2.3", OWN, "10.1.2.5"], 2), (["10.1.2.3", OWN], 4)],
)
def test_the_peer_count_must_equal_the_world_size(made, peers, world):
    net, backend = made
    job, wid = _job()
    with pytest.raises(GangNetworkError):
        net.prepare(job, _gang(rank=1, peers=peers, world=world), wid)
    assert backend.of("apply") == []
    _control(net, backend)


def test_this_ranks_own_entry_must_be_a_local_address(made):
    net, backend = made  # the node's only address is OWN
    job, wid = _job()
    with pytest.raises(GangNetworkError):
        net.prepare(job, _gang(rank=1, peers=["10.1.2.3", "10.1.2.77"]), wid)  # rank 1 != local
    with pytest.raises(GangNetworkError):  # the right list, but this rank's slot is not ours
        net.prepare(job, _gang(rank=1, peers=[OWN, "10.1.2.3"]), wid)
    assert backend.of("apply") == []
    _control(net, backend)


@pytest.mark.parametrize("count", [2, 16])
def test_valid_private_unicast_peers_are_accepted(monkeypatch, count):
    net, backend = _make(monkeypatch, own="10.1.2.1")
    net.startup_sweep()
    backend.calls.clear()
    peers = [f"10.1.2.{i}" for i in range(1, count + 1)]
    job, wid = _job()
    net.prepare(job, _gang(rank=0, peers=peers, own="10.1.2.1"), wid)
    assert len(backend.of("apply")) == 1 and net.grant(wid, 1) is not None


def test_ipv6_unique_local_peers_are_accepted(monkeypatch):
    net, _backend = _make(monkeypatch, own="fd00::4")
    net.startup_sweep()
    job, wid = _job()
    net.prepare(job, _gang(rank=1, own="fd00::4", others=("fd00::3",)), wid)
    assert net.grant(wid, 1) is not None


# -- unit 4 (scheduled removal) and unit 6: ordering -----------------------------------------


def test_a_failed_apply_raises_and_the_job_is_scheduled_for_removal(made):
    net, backend = made
    backend.fail["apply"] = [GangNetworkError("read-back mismatch")]
    job, wid = _job()
    with pytest.raises(GangNetworkError):
        net.prepare(job, _gang(), wid)
    assert net.grant(wid, 1) is None, "no grant after a failed apply"
    _pending(net, _idle(wid), set())
    assert [(c.job, c.attempt) for c in backend.whole_job_removals()] == [(job, None)]


def test_an_unexpected_backend_error_is_wrapped_and_fail_closed(made):
    net, backend = made
    backend.fail["apply"] = [OSError("the pipe broke")]
    job, wid = _job()
    with pytest.raises(GangNetworkError):  # JobSync only catches GangNetworkError
        net.prepare(job, _gang(), wid)
    assert net.grant(wid, 1) is None


def test_a_new_attempt_applies_before_it_removes_the_old_attempts_rules(made):
    net, backend = made
    job, wid = _job()
    net.prepare(job, _gang(attempt=1), wid)
    net.prepare(job, _gang(attempt=2), wid)
    steps = [(c.op, c.attempt) for c in backend.mutations() if c.op != "sweep"]
    assert steps.index(("apply", 2)) < steps.index(("remove_job", 2))
    applied = 0
    for op, attempt in steps:  # every pruning keeps the attempt applied so far
        if op == "apply":
            applied = attempt
        else:
            assert attempt == applied, steps
    assert net.grant(wid, 2) is not None


def test_a_failed_new_attempt_leaves_the_old_rules_in_place(made):
    net, backend = made
    job, wid = _job()
    net.prepare(job, _gang(attempt=1), wid)
    backend.fail["apply"] = [GangNetworkError("refused")]
    before = len(backend.calls)
    with pytest.raises(GangNetworkError):
        net.prepare(job, _gang(attempt=2), wid)
    assert [c.op for c in backend.calls[before:] if c.op == "remove_job"] == []
    assert net.grant(wid, 2) is None


def test_release_removes_nothing_while_the_rank_still_has_a_process(made):
    """Defect 1 and invariant 8."""
    net, backend = made
    job, wid = _job()
    net.prepare(job, _gang(), wid)
    net.release(job)
    assert backend.whole_job_removals() == [], "release itself must not remove anything"
    _pending(net, _idle(wid, process=True), set())
    _pending(net, {wid: {"state": "running", "has_process": True}}, set())
    assert backend.whole_job_removals() == []
    _pending(net, _idle(wid, process=False), set())
    assert [(c.job, c.attempt) for c in backend.whole_job_removals()] == [(job, None)]
    _pending(net, _idle(wid, process=False), set())  # exactly once
    _pending(net, {}, set())
    assert len(backend.whole_job_removals()) == 1


def test_a_workload_missing_from_the_snapshot_has_no_process(made):
    net, backend = made
    job, wid = _job()
    net.prepare(job, _gang(), wid)
    net.release(job)
    _pending(net, {}, set())
    assert len(backend.whole_job_removals()) == 1


def test_a_job_that_is_still_held_is_not_removed(made):
    net, backend = made
    job, wid = _job()
    net.prepare(job, _gang(), wid)
    net.release(job)
    _pending(net, {}, {job})
    assert backend.whole_job_removals() == []
    _pending(net, {}, set())
    assert len(backend.whole_job_removals()) == 1


def test_a_failed_removal_is_retried_at_the_next_sync_and_never_raises(made):
    net, backend = made
    job, wid = _job()
    net.prepare(job, _gang(), wid)
    backend.fail["remove_job"] = [GangNetworkError("timeout")]  # armed after prepare's pruning
    net.release(job)
    _pending(net, {}, set())  # fails: must not raise
    _pending(net, {}, set())  # retried
    _pending(net, {}, set())  # done: not again
    assert len(backend.whole_job_removals()) == 2


def test_release_is_idempotent_and_never_raises(made):
    net, backend = made
    job, wid = _job()
    net.prepare(job, _gang(), wid)
    net.release(job)
    net.release(job)
    net.release(str(uuid.uuid4()))  # a job it never saw
    _pending(net, {}, set())
    _pending(net, {}, set())
    assert [c.job for c in backend.whole_job_removals()].count(job) == 1


def test_the_old_attempts_pending_removal_never_deletes_the_new_attempts_rules(made):
    """The JobSync newer-attempt path: release(job) then prepare(job, attempt 2). Whatever
    removal runs afterwards must keep attempt 2 (the grant stays valid)."""
    net, backend = made
    job, wid = _job()
    net.prepare(job, _gang(attempt=1), wid)
    net.release(job)
    net.prepare(job, _gang(attempt=2), wid)
    after = len(backend.calls)
    _pending(net, {}, set())
    _pending(net, _idle(wid), set())
    unsafe = [c for c in backend.calls[after:] if c.op == "remove_job" and c.attempt != 2]
    assert unsafe == [], f"attempt 2's rules would be removed: {unsafe}"
    assert net.grant(wid, 2) is not None


# -- unit 8 / invariant 1: the grant ---------------------------------------------------------


def test_no_grant_without_a_prepare(made):
    net, _ = made
    _, wid = _job()
    assert net.grant(wid, 1) is None


def test_a_grant_exists_only_after_the_rules_were_applied(made):
    net, backend = made
    job, wid = _job()
    seen = []
    original = backend.apply

    def watching(*args, **kwargs):
        seen.append(net.grant(wid, 1))  # during the apply there is nothing to grant yet
        return original(*args, **kwargs)

    backend.apply = watching
    net.prepare(job, _gang(), wid)
    assert seen == [None]
    grant = net.grant(wid, 1)
    assert grant is not None
    assert grant.package_sid == FakeIsolation.package_sid(wid)
    assert grant.attempt == 1


def test_a_grant_for_another_attempt_is_refused(made):
    net, _ = made
    job, wid = _job()
    net.prepare(job, _gang(attempt=3), wid)
    assert net.grant(wid, 2) is None and net.grant(wid, 4) is None
    assert net.grant(wid, 3) is not None


def test_a_grant_for_another_workload_is_refused(made):
    net, _ = made
    job, wid = _job()
    net.prepare(job, _gang(), wid)
    assert net.grant(_job()[1], 1) is None


def test_release_then_grant_is_refused_immediately(made):
    """Invariant 8: unregistered first, rules removed later."""
    net, _ = made
    job, wid = _job()
    net.prepare(job, _gang(), wid)
    assert net.grant(wid, 1) is not None
    net.release(job)
    assert net.grant(wid, 1) is None


def test_a_newer_attempt_replaces_the_registration(made):
    net, _ = made
    job, wid = _job()
    net.prepare(job, _gang(attempt=1), wid)
    net.prepare(job, _gang(attempt=2), wid)
    assert net.grant(wid, 1) is None and net.grant(wid, 2) is not None


def test_concurrent_grants_and_releases_are_safe(made):
    """The grant is asked for on the governor thread while the sync thread releases."""
    net, _ = made
    job, wid = _job()
    net.prepare(job, _gang(), wid)
    barrier = threading.Barrier(9, timeout=10)
    results: list[object] = []
    errors: list[BaseException] = []

    def ask():
        try:
            barrier.wait()
            for _ in range(200):
                results.append(net.grant(wid, 1))
        except BaseException as exc:  # noqa: BLE001 - re-raised below
            errors.append(exc)

    threads = [threading.Thread(target=ask) for _ in range(8)]
    for thread in threads:
        thread.start()
    barrier.wait()
    net.release(job)
    for thread in threads:
        thread.join(timeout=30)
    assert not errors and not any(t.is_alive() for t in threads)
    assert net.grant(wid, 1) is None
    # grants are all-or-nothing objects: every result is None or a complete grant
    assert all(r is None or r.attempt == 1 for r in results)
