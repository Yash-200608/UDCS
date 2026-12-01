"""M6c, `winplat/firewall.py`: the pure rule logic and the PowerShell backend behind a fake
runner (docs/design/m6c-gang-network.md, "Tests", unit items 1, 3, 4, 5, 12 and the rule
tables of sections A and B; security invariants 4, 5, 6 and 9).

Platform independent: no PowerShell is started here. The fake runner stands in for the
default runner and records what the backend hands it.

Shapes the design leaves open, taken from the module as it exists (change them in one
place, the helpers below, if the module changes):
- `runner(argv, env, timeout) -> RunnerResult(returncode, stdout: bytes, timed_out,
  truncated)`;
- `build_rule_set(...)` returns `Rule` objects (a frozen dataclass with `to_wire()`);
  `PowerShellFirewall.apply(rules)`, `remove_job(scope, job_id, keep_attempt=None, *,
  only_attempt=None)`, `sweep(scope)`, `status()`; `ports` are ints or (low, high) pairs;
- the request is one JSON object in `UDCS_FW_REQUEST` with the operation under "op"; the
  reply carries read-back rules under "rules" (apply) and the status under "status".
"""

from __future__ import annotations

import base64
import copy
import dataclasses
import hashlib
import ipaddress
import json
import random
import re
import uuid
from pathlib import Path

import pytest

from udcs_agent import gang_network
from udcs_agent.gang_network import GangNetworkError
from udcs_agent.winplat import firewall as fw

SCOPE = "a1b2c3d4"
JOB = "3f2b8c1e-5d4a-4b6f-9a7e-0123456789ab"
SID = "S-1-15-2-11-22-33-44-55-66-77"
OWN = "10.1.2.4"
PEERS = ["10.1.2.3", "10.1.2.4"]
PORT_PAIRS = [(29500, 29999), (49152, 65535)]
GOOD = dict(
    scope=SCOPE, job_id=JOB, attempt=2, package_sid=SID, own=OWN, peers=PEERS, ports=PORT_PAIRS
)
REQUEST_VAR = "UDCS_FW_REQUEST"
ALLOWED_ENV = {"systemroot", "windir", "temp", "psmodulepath", REQUEST_VAR.lower()}
REJECTED = (GangNetworkError, ValueError)
ROLES = [
    "in-block",
    "out-block",
    "out-ports",
    "out-udp",
    "out-icmp4",
    "out-icmp6",
    "in-ports",
    "in-udp",
    "in-allow",
    "out-allow",
]
FULL = {4: 2**32 - 1, 6: 2**128 - 1}

WIRE_STATUS = {
    "profiles": [
        {"name": n, "enabled": "True", "allow_local_rules": "True", "default_inbound": "Block"}
        for n in ("Domain", "Private", "Public")
    ],
    "service": "Running",
    "addresses": [{"ip": OWN, "category": "Private", "prefix": 24}],
    "dynamic_tcp": {"start": 49152, "count": 16384},
    "language_mode": "FullLanguage",
    "ps_version": "5.1.26100.1",
}


def test_the_module_and_the_gang_network_share_one_error_type():
    """JobSync catches `gang_network.GangNetworkError`; the backend must raise that one."""
    assert fw.GangNetworkError is gang_network.GangNetworkError


# -- helpers: rules ---------------------------------------------------------------------------
# A rule is viewed as its wire dict: name, direction, action, protocol, package,
# remote_addresses, local_addresses, remote_ports, local_ports, profile, enabled, group.


def _wire(rule) -> dict:
    return copy.deepcopy(rule.to_wire() if hasattr(rule, "to_wire") else dict(rule))


def _rules(**changes):
    a = {**GOOD, **changes}
    return fw.build_rule_set(
        a["scope"], a["job_id"], a["attempt"], a["package_sid"], a["own"], a["peers"], a["ports"]
    )


def _views(**changes) -> list[dict]:
    return [_wire(r) for r in _rules(**changes)]


def _role(view) -> str:
    match = re.fullmatch(r"UDCS-gang-[0-9a-f]{8}-[0-9a-f-]{36}-\d+-(.+)", view["name"])
    assert match, view["name"]
    return match.group(1)


def _by_role(views):
    return {_role(v): v for v in views}


def _is(value, expected) -> bool:
    return str(value).lower() == str(expected).lower()


def _tokens(value) -> list[str]:
    if isinstance(value, (list, tuple, set)):
        return [t for v in value for t in _tokens(v)]
    return [t.strip() for t in str(value).split(",") if t.strip()]


def _interval(item):
    """(family, low, high) from a network, a (low, high) pair, "low-high" or CIDR text."""
    if isinstance(item, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
        return (item.version, int(item[0]), int(item[-1]))
    if isinstance(item, (tuple, list)):
        lo, hi = (ipaddress.ip_address(x) for x in item)
        return (lo.version, int(lo), int(hi))
    text = str(item)
    if "-" in text:
        lo, hi = (ipaddress.ip_address(x.strip()) for x in text.split("-"))
        return (lo.version, int(lo), int(hi))
    if "/" in text:
        return _interval(ipaddress.ip_network(text, strict=False))
    address = ipaddress.ip_address(text)
    return (address.version, int(address), int(address))


def _intervals(result):
    items = [i for v in result.values() for i in v] if isinstance(result, dict) else list(result)
    out = [_interval(i) for i in items]
    assert all(lo <= hi for _, lo, hi in out), "an empty or inverted range"
    return out


def _merged(intervals):
    merged: list[tuple[int, int, int]] = []
    for fam, lo, hi in sorted(intervals):
        if merged and merged[-1][0] == fam and lo <= merged[-1][2] + 1:
            merged[-1] = (fam, merged[-1][1], max(merged[-1][2], hi))
        else:
            merged.append((fam, lo, hi))
    return merged


def _normalised(peer: str):
    address = ipaddress.ip_address(peer)
    if address.version == 6 and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return address


def _port_set(value) -> set[int]:
    ports: set[int] = set()
    for token in _tokens(value):
        lo, _, hi = token.partition("-")
        ports.update(range(int(lo), int(hi or lo) + 1))
    return ports


ALLOWED_PORTS = {p for lo, hi in PORT_PAIRS for p in range(lo, hi + 1)}


# -- unit 1: complement_ranges ---------------------------------------------------------------


def _assert_partition(peers):
    """The peers and the complement tile all of IPv4 and IPv6 exactly: nothing missing and
    no overlap (the sizes add up to the whole space AND the union is the whole space)."""
    result = _intervals(fw.complement_ranges(peers))
    singles = {(a.version, int(a)) for a in map(_normalised, peers)}
    peer_intervals = [(fam, n, n) for fam, n in singles]
    assert _merged(result + peer_intervals) == [(4, 0, FULL[4]), (6, 0, FULL[6])]
    assert sum(hi - lo + 1 for _, lo, hi in result) + len(singles) == 2**32 + 2**128
    for fam, n in singles:  # no peer is inside the complement
        assert not any(f == fam and lo <= n <= hi for f, lo, hi in result)


def _random_peers(count, seed, v6_every=0):
    rng = random.Random(seed)  # noqa: S311 - test data
    peers = set()
    while len(peers) < count:
        if v6_every and len(peers) % v6_every == 0:
            peers.add(str(ipaddress.IPv6Address(rng.getrandbits(128))))
        else:
            peers.add(str(ipaddress.IPv4Address(rng.getrandbits(32))))
    return sorted(peers)


@pytest.mark.parametrize(
    "peers",
    [
        pytest.param(["10.1.2.3"], id="single-v4"),
        pytest.param(["fd00::7"], id="single-v6"),
        pytest.param(["10.0.0.1", "10.0.0.2", "10.0.0.3"], id="adjacent"),
        pytest.param(["10.0.0.1", "10.0.0.3"], id="gap-of-one"),
        pytest.param(
            ["0.0.0.0", "255.255.255.255", "::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"],  # noqa: S104
            id="boundary-addresses",
        ),
        pytest.param(["0.0.0.1", "255.255.255.254"], id="next-to-boundary"),
        pytest.param(["10.1.2.3", "fd00::1", "192.168.1.1", "fe80::9"], id="mixed"),
        pytest.param(_random_peers(16, seed=1), id="16-random-v4"),
        pytest.param(_random_peers(16, seed=2, v6_every=2), id="16-random-mixed"),
    ],
)
def test_peers_and_their_complement_tile_the_whole_address_space(peers):
    """Unit 1."""
    _assert_partition(peers)


def test_an_ipv4_mapped_peer_is_the_same_as_its_ipv4_form():
    """Unit 1 (normalisation): ::ffff:a.b.c.d must not leave a hole or a duplicate."""
    mapped = _merged(_intervals(fw.complement_ranges(["::ffff:10.0.0.1", "10.0.0.9"])))
    plain = _merged(_intervals(fw.complement_ranges(["10.0.0.1", "10.0.0.9"])))
    assert mapped == plain
    _assert_partition(["::ffff:10.0.0.1", "10.0.0.9"])


# -- rule names (invariant 9) ----------------------------------------------------------------


@pytest.mark.parametrize("role", ROLES)
def test_rule_name_regex_accepts_exactly_the_documented_shape(role):
    assert fw.RULE_NAME_RE.fullmatch(f"UDCS-gang-{SCOPE}-{JOB}-3-{role}")


@pytest.mark.parametrize(
    "name",
    [
        "UDCS-gang-evil",
        f"UDCS-gang-{SCOPE}-{JOB}-3-in-block-extra",  # trailing suffix
        f"UDCS-gang-{SCOPE}-{JOB}-3-in-block\n",  # `$` must not accept a trailing newline
        f"xUDCS-gang-{SCOPE}-{JOB}-3-in-block",  # leading text
        f"UDCS-gang-{SCOPE.upper()}-{JOB}-3-in-block",  # scope is lower-case hex
        f"UDCS-gang-{SCOPE[:7]}-{JOB}-3-in-block",
        f"UDCS-gang-{SCOPE}-{JOB.upper()}-3-in-block",
        f"UDCS-gang-{SCOPE}-{JOB}-x-in-block",
        f"UDCS-gang-{SCOPE}-{JOB}-3-evil",
        f"UDCS-exp-m6c-{SCOPE}-in-block",
        "Core Networking - DNS (UDP-Out)",
        "",
    ],
)
def test_rule_name_regex_rejects_decoys(name):
    """Unit 12 (decoys that must survive a sweep never match the name pattern)."""
    assert fw.RULE_NAME_RE.fullmatch(name) is None


def test_the_name_pattern_does_not_depend_on_the_scope_being_ours():
    """A sweep compares the scope separately: another agent's rule has the same shape."""
    other = f"UDCS-gang-0f0f0f0f-{JOB}-1-in-block"
    assert fw.RULE_NAME_RE.fullmatch(other)
    assert other.split("-")[2] != SCOPE


# -- build_rule_set: sections A and B, security invariants 4 and 5 ----------------------------


def test_the_rule_set_has_the_ten_documented_rules_with_derived_names():
    views = _views()
    names = [v["name"] for v in views]
    assert sorted(names) == sorted(f"UDCS-gang-{SCOPE}-{JOB}-2-{role}" for role in ROLES)
    assert all(fw.RULE_NAME_RE.fullmatch(n) for n in names)


def test_every_rule_is_package_scoped_enabled_on_any_profile_and_grouped():
    """Security invariant 4: a rule without a package is never created."""
    for view in _views():
        assert view["package"] == SID
        assert _is(view["profile"], "Any")
        assert view["enabled"] is True
        assert view["group"] == "UDCS gang network"


def test_blocks_come_before_allows():
    """Unit 6 (ordering): a half-applied set must never be more permissive than a full one."""
    actions = [v["action"].lower() for v in _views()]
    assert actions.count("block") == 8 and actions.count("allow") == 2
    assert max(i for i, a in enumerate(actions) if a == "block") < min(
        i for i, a in enumerate(actions) if a == "allow"
    )


def test_direction_action_and_protocol_per_role():
    """Security invariant 5."""
    by = _by_role(_views())
    expected = {
        "in-block": ("inbound", "block", "any"),
        "out-block": ("outbound", "block", "any"),
        "out-ports": ("outbound", "block", "tcp"),
        "out-udp": ("outbound", "block", "udp"),
        "out-icmp4": ("outbound", "block", "icmpv4"),
        "out-icmp6": ("outbound", "block", "icmpv6"),
        "in-ports": ("inbound", "block", "tcp"),
        "in-udp": ("inbound", "block", "udp"),
        "in-allow": ("inbound", "allow", "tcp"),
        "out-allow": ("outbound", "allow", "tcp"),
    }
    for role, (direction, action, protocol) in expected.items():
        assert _is(by[role]["direction"], direction), role
        assert _is(by[role]["action"], action), role
        assert _is(by[role]["protocol"], protocol), role


def test_the_block_rules_cover_exactly_the_complement_of_the_peers():
    by = _by_role(_views())
    want = _merged(_intervals(fw.complement_ranges(PEERS)))
    for role in ("in-block", "out-block"):
        have = _merged([_interval(t) for t in _tokens(by[role]["remote_addresses"])])
        assert have == want, role


def test_allow_and_port_and_udp_rules_name_only_the_peers():
    by = _by_role(_views())
    for role in (
        "out-ports",
        "out-udp",
        "out-icmp4",
        "out-icmp6",
        "in-ports",
        "in-udp",
        "in-allow",
        "out-allow",
    ):
        remote = {_interval(t) for t in _tokens(by[role]["remote_addresses"])}
        assert remote == {_interval(p) for p in PEERS}, role


def test_inbound_allow_is_bound_to_the_own_address_and_the_allowed_ports():
    by = _by_role(_views())
    assert _tokens(by["in-allow"]["local_addresses"]) == [OWN]
    assert _port_set(by["in-allow"]["local_ports"]) == ALLOWED_PORTS
    assert _port_set(by["out-allow"]["remote_ports"]) == ALLOWED_PORTS


def test_outbound_ports_rule_blocks_exactly_the_ports_outside_the_allowed_ones():
    by = _by_role(_views())
    blocked = _port_set(by["out-ports"]["remote_ports"])
    assert not blocked & ALLOWED_PORTS
    assert blocked | ALLOWED_PORTS == set(range(1, 65536))


def test_inbound_ports_rule_blocks_exactly_the_local_ports_outside_the_allowed_ones():
    """Security invariant 5: inbound from peers is only to the allowed ports."""
    by = _by_role(_views())
    rule = by["in-ports"]
    assert rule["local_addresses"] == [] and rule["remote_ports"] == []
    blocked = _port_set(rule["local_ports"])
    assert not blocked & ALLOWED_PORTS
    assert blocked | ALLOWED_PORTS == set(range(1, 65536))
    assert len(blocked) + len(ALLOWED_PORTS) == 65535
    assert rule["local_ports"] == ["1-29499", "30000-49151"]


def test_inbound_ports_and_udp_rules_have_exact_parameters():
    by = _by_role(_views())
    peers = sorted(PEERS)
    ports = by["in-ports"]
    assert (ports["direction"], ports["action"], ports["protocol"]) == ("Inbound", "Block", "TCP")
    assert ports["remote_addresses"] == peers and ports["remote_ports"] == []
    udp = by["in-udp"]
    assert (udp["direction"], udp["action"], udp["protocol"]) == ("Inbound", "Block", "UDP")
    assert udp["remote_addresses"] == peers
    assert udp["local_addresses"] == [] and udp["local_ports"] == [] and udp["remote_ports"] == []
    for view in (ports, udp):
        assert view["package"] == SID and view["profile"] == "Any" and view["enabled"] is True


@pytest.mark.parametrize(
    "allowed",
    [
        pytest.param(PORT_PAIRS, id="documented"),
        pytest.param([(1, 1024), (65535, 65535)], id="both-ends"),
        pytest.param([5, 7, (9, 11), (10, 20)], id="overlapping-singles"),
        pytest.param([(2, 65534)], id="only-the-ends-blocked"),
    ],
)
def test_inbound_and_outbound_port_blocks_complement_the_allowed_ports_exactly(allowed):
    by = _by_role(_views(ports=allowed))
    want = _port_set(by["in-allow"]["local_ports"])
    for role, key in (("in-ports", "local_ports"), ("out-ports", "remote_ports")):
        blocked = _port_set(by[role][key])
        assert not blocked & want, role
        assert blocked | want == set(range(1, 65536)), role
        assert len(blocked) + len(want) == 65535, role


@pytest.mark.parametrize(
    "bad",
    [
        {"package_sid": "S-1-5-18"},
        {"package_sid": "S-1-15-2-1-2-3-4-5-6"},
        {"package_sid": "S-1-15-2-1-2-3-4-5-6-7-8"},
        {"package_sid": "S-1-15-3-1-2-3-4-5-6-7"},
        {"package_sid": "S-1-15-2-1-2-3-4-5-6-12345678901"},
        {"package_sid": ""},
        {"scope": "A1B2C3D4"},
        {"scope": "a1b2c3d"},
        {"scope": "a1b2c3d4e"},
        {"job_id": JOB.upper()},
        {"job_id": JOB.replace("-", "")},
        {"attempt": 0},
        {"attempt": 10**9 + 1},
        {"attempt": True},
        {"peers": ["10.1.2.3,Any", OWN]},
        {"peers": ["127.0.0.1", OWN]},
        {"peers": ["10.1.2.3", "10.1.2.3", OWN]},
        {"own": "10.1.2.99"},  # not one of the peers
    ],
)
def test_build_rule_set_refuses_invalid_values(bad):
    """Unit 3 / invariant 6: every value is validated in Python before a rule exists."""
    with pytest.raises(REJECTED):
        _rules(**bad)


def test_the_highest_and_lowest_valid_attempts_are_accepted():
    assert _rules(attempt=10**9) and _rules(attempt=1)


# -- unit 5: read-back ------------------------------------------------------------------------


def _readback() -> list[dict]:
    return _views()


def test_an_exact_readback_is_accepted_as_wire_dicts_and_as_rules():
    fw.verify_readback(_rules(), _readback())
    fw.verify_readback(_rules(), _rules())


def _drop_last(actual):
    actual.pop()


def _drop_first(actual):
    actual.pop(0)


def _on(role, key, value):
    def mutate(actual):
        _by_role(actual)[role][key] = value

    return mutate


def _flip(role, key, first, second):
    def mutate(actual):
        rule = _by_role(actual)[role]
        rule[key] = second if _is(rule[key], first) else first

    return mutate


def _drop_role(role):
    def mutate(actual):
        actual[:] = [v for v in actual if _role(v) != role]

    return mutate


def _empty(actual):
    actual.clear()


@pytest.mark.parametrize(
    "mutate",
    [
        pytest.param(_on("in-block", "package", "S-1-15-2-9-9-9-9-9-9-9"), id="wrong-package"),
        pytest.param(_on("out-allow", "package", ""), id="no-package"),
        pytest.param(_drop_last, id="missing-allow-rule"),
        pytest.param(_drop_first, id="missing-block-rule"),
        pytest.param(_empty, id="nothing-read-back"),
        pytest.param(_on("in-block", "profile", "Private"), id="profile-not-any"),
        pytest.param(_on("out-block", "enabled", False), id="disabled"),
        pytest.param(_flip("in-allow", "action", "Allow", "Block"), id="allow-became-block"),
        pytest.param(_flip("in-block", "action", "Block", "Allow"), id="block-became-allow"),
        pytest.param(_flip("out-allow", "direction", "Outbound", "Inbound"), id="wrong-direction"),
        pytest.param(_on("in-allow", "remote_addresses", ["10.9.9.9"]), id="different-address-set"),
        pytest.param(_on("out-block", "remote_addresses", []), id="block-became-any-address"),
        pytest.param(
            _on("in-allow", "local_addresses", ["10.1.2.99"]), id="different-local-address"
        ),
        pytest.param(_on("out-udp", "protocol", "TCP"), id="udp-rule-became-tcp"),
        pytest.param(_on("out-allow", "remote_ports", []), id="allowed-ports-became-any"),
        pytest.param(_drop_role("in-ports"), id="missing-inbound-ports-rule"),
        pytest.param(_drop_role("in-udp"), id="missing-inbound-udp-rule"),
        pytest.param(_on("in-ports", "local_ports", []), id="inbound-ports-became-any"),
        pytest.param(_on("in-ports", "local_ports", ["1-65535"]), id="inbound-ports-blocks-all"),
        pytest.param(_on("in-ports", "remote_addresses", []), id="inbound-ports-any-peer"),
        pytest.param(_on("in-udp", "protocol", "TCP"), id="inbound-udp-became-tcp"),
        pytest.param(_on("in-udp", "action", "Allow"), id="inbound-udp-became-allow"),
        pytest.param(_on("in-udp", "remote_addresses", []), id="inbound-udp-any-peer"),
        pytest.param(_on("out-icmp4", "protocol", "TCP"), id="icmp4-rule-became-tcp"),
        pytest.param(_on("out-icmp6", "protocol", "ICMPv4"), id="icmp6-rule-became-icmp4"),
        pytest.param(_on("out-icmp4", "remote_addresses", []), id="icmp4-any-peer"),
        pytest.param(_drop_role("out-icmp4"), id="missing-icmp4-rule"),
        pytest.param(_drop_role("out-icmp6"), id="missing-icmp6-rule"),
    ],
)
def test_a_mismatching_readback_is_refused(mutate):
    """Unit 5."""
    actual = _readback()
    mutate(actual)
    with pytest.raises(GangNetworkError):
        fw.verify_readback(_rules(), actual)


# -- the fake runner and the backend ---------------------------------------------------------


def _result(reply, returncode=0, **flags):
    body = reply if isinstance(reply, bytes) else json.dumps(reply).encode()
    return fw.RunnerResult(returncode=returncode, stdout=body, **flags)


def _op(request) -> str:
    return str(request["op"])


class FakeRunner:
    """Records (argv, env, timeout) per call; answers like a healthy firewall unless told
    otherwise. `behaviour(request)` may return a reply object or a RunnerResult."""

    def __init__(self, behaviour=None, readback=None):
        self.calls: list[tuple[list[str], dict[str, str], float]] = []
        self.behaviour = behaviour
        self.readback = readback if readback is not None else _views()

    def __call__(self, argv, env, timeout):
        self.calls.append((list(argv), dict(env), timeout))
        request = json.loads(env[REQUEST_VAR])
        if self.behaviour is not None:
            reply = self.behaviour(request)
        else:
            reply = {"ok": True}
            if _op(request) in ("apply", "read"):
                reply["rules"] = self.readback
            elif _op(request) == "status":
                reply["status"] = WIRE_STATUS
            else:
                reply["removed"] = []
        return reply if isinstance(reply, fw.RunnerResult) else _result(reply)

    def requests(self):
        return [json.loads(env[REQUEST_VAR]) for _, env, _ in self.calls]

    def ops(self):
        return [_op(r) for r in self.requests()]


def _calls(fb):
    """Every operation, with valid values."""
    return {
        "status": lambda: fb.status(),
        "apply": lambda: fb.apply(_rules()),
        "remove_job": lambda: fb.remove_job(SCOPE, JOB, 2),
        "remove_job_all": lambda: fb.remove_job(SCOPE, JOB),
        "sweep": lambda: fb.sweep(SCOPE),
    }


def test_a_healthy_firewall_answers_every_operation():
    runner = FakeRunner()
    fb = fw.PowerShellFirewall(runner)
    for call in _calls(fb).values():
        call()
    assert runner.ops() == ["status", "apply", "remove_job", "remove_job", "sweep"]
    assert fb.status().problems() == []


# -- unit 3: injection never reaches the runner ----------------------------------------------

INJECTED_JOB_IDS = [
    "x'; Remove-NetFirewallRule -All; '",
    "$(calc)",
    f"{JOB}\nRemove-NetFirewallRule -All",
    f"{JOB}; calc",
    JOB.upper(),
    JOB.replace("-", ""),
    "{" + JOB + "}",
    "urn:uuid:" + JOB,
    "",
    "../../x",
    None,
    12345,
]
INJECTED_PEERS = [
    "10.0.0.1,Any",
    "10.0.0.1; Remove-NetFirewallRule -All; #",
    "Any",
    "*",
    "10.0.0.0/8",
    "10.0.0.1-10.0.0.9",
    " 10.0.0.1",
    "localhost",
    "$(calc)",
    "10.0.0.1\n",
]
INJECTED_SIDS = [
    "S-1-5-18",
    "S-1-15-2-1-2-3-4-5-6",
    "S-1-15-2-1-2-3-4-5-6-7; calc",
    "S-1-15-2-1-2-3-4-5-6-7\nRemove-NetFirewallRule -All",
    "S-1-15-3-1-2-3-4-5-6-7",
    "'; calc; '",
]
INJECTED_SCOPES = ["A1B2C3D4", "a1b2c3d", "a1b2c3d'; calc", "../..", "", "a1b2c3d4\n", None]


def _fresh():
    runner = FakeRunner()
    return runner, fw.PowerShellFirewall(runner)


@pytest.mark.parametrize("job_id", INJECTED_JOB_IDS)
def test_a_hostile_job_id_never_reaches_the_runner(job_id):
    """Unit 3 / invariant 6."""
    runner, fb = _fresh()
    with pytest.raises(REJECTED):
        fb.apply(_rules(job_id=job_id))
    with pytest.raises(REJECTED):
        fb.remove_job(SCOPE, job_id, 1)
    assert runner.calls == []


@pytest.mark.parametrize("peer", INJECTED_PEERS)
def test_a_hostile_peer_never_reaches_the_runner(peer):
    runner, fb = _fresh()
    with pytest.raises(REJECTED):
        fb.apply(_rules(peers=[peer, OWN]))
    with pytest.raises(REJECTED):
        fb.apply(_rules(own=peer))
    assert runner.calls == []


@pytest.mark.parametrize("sid", INJECTED_SIDS)
def test_a_foreign_or_hostile_package_sid_never_reaches_the_runner(sid):
    runner, fb = _fresh()
    with pytest.raises(REJECTED):
        fb.apply(_rules(package_sid=sid))
    assert runner.calls == []


@pytest.mark.parametrize("scope", INJECTED_SCOPES)
def test_a_hostile_scope_never_reaches_the_runner(scope):
    runner, fb = _fresh()
    with pytest.raises(REJECTED):
        fb.apply(_rules(scope=scope))
    with pytest.raises(REJECTED):
        fb.remove_job(scope, JOB)
    with pytest.raises(REJECTED):
        fb.sweep(scope)
    assert runner.calls == []


@pytest.mark.parametrize("attempt", [0, -1, 10**9 + 1, True, "2", 1.5, None])
def test_a_hostile_attempt_never_reaches_the_runner(attempt):
    runner, fb = _fresh()
    with pytest.raises(REJECTED):
        fb.apply(_rules(attempt=attempt))
    if attempt is not None:  # None means "keep nothing" for remove_job
        with pytest.raises(REJECTED):
            fb.remove_job(SCOPE, JOB, attempt)
    assert runner.calls == []


@pytest.mark.parametrize(
    "ports", [[0], [70000], [(5, 1)], [(0, 10)], ["80; calc"], [80.5], [True], [(1, 2, 3)]]
)
def test_hostile_ports_never_reach_the_runner(ports):
    runner, fb = _fresh()
    with pytest.raises(REJECTED):
        fb.apply(_rules(ports=ports))
    assert runner.calls == []


def _tampered(**changes):
    rules = _rules()
    return [dataclasses.replace(rules[0], **changes), *rules[1:]]


@pytest.mark.parametrize(
    "changes",
    [
        {"name": "UDCS-gang-evil"},
        {"name": f"UDCS-gang-{SCOPE}-{JOB}-2-in-block'; calc; '"},
        {"name": f"UDCS-gang-0f0f0f0f-{JOB}-2-in-block"},  # a different scope in one rule
        {"name": f"UDCS-gang-{SCOPE}-{uuid.uuid4()}-2-in-block"},  # a different job
        {"name": f"UDCS-gang-{SCOPE}-{JOB}-3-in-block"},  # a different attempt
        {"package": "S-1-5-18"},
        {"package": ""},
        {"package": "S-1-15-2-9-9-9-9-9-9-9"},  # a different package in one rule
        {"profile": "Private"},
        {"enabled": False},
        {"group": "Core Networking"},
    ],
)
def test_apply_refuses_a_tampered_rule_before_calling_the_runner(changes):
    """Invariant 4 and 9: a rule without the validated package, Profile Any, Enabled and
    the UDCS group, or outside the one job/attempt, is never sent."""
    runner, fb = _fresh()
    with pytest.raises(REJECTED):
        fb.apply(_tampered(**changes))
    with pytest.raises(REJECTED):
        fb.apply([])
    assert runner.calls == []


def _run_every_operation():
    runner = FakeRunner()
    fb = fw.PowerShellFirewall(runner)
    for name, call in _calls(fb).items():
        before = len(runner.calls)
        call()
        assert len(runner.calls) > before, f"{name} never reached the runner"
    return runner


def test_argv_is_the_same_constant_for_every_operation_and_request():
    runner = _run_every_operation()
    changed = dict(job_id=str(uuid.uuid4()), attempt=7, scope="0f0f0f0f", peers=["10.5.5.5", OWN])
    other = FakeRunner(readback=_views(**changed))
    fw.PowerShellFirewall(other).apply(_rules(**changed))
    argvs = {tuple(argv) for argv, _, _ in runner.calls + other.calls}
    assert len(argvs) == 1, "argv varies with the operation or the request"
    argv = list(argvs.pop())
    assert len(argv) == 6
    assert argv[0].lower().endswith(r"\windowspowershell\v1.0\powershell.exe")
    assert re.match(r"^[A-Za-z]:\\", argv[0]), "argv[0] must be an absolute path"
    assert argv[1:5] == ["-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand"]


def test_the_request_travels_only_in_the_environment_variable():
    runner = _run_every_operation()
    secrets = [JOB, SID, SCOPE, OWN, "10.1.2.3", "29500", "49152"]
    for argv, env, _ in runner.calls:
        joined = " ".join(argv)
        assert not any(s in joined for s in secrets), "request data leaked into argv"
        assert isinstance(json.loads(env[REQUEST_VAR]), dict)  # exactly one JSON object
        assert {k.lower() for k in env} <= ALLOWED_ENV, sorted(env)
        assert not any(s in v for k, v in env.items() if k != REQUEST_VAR for s in secrets)
    apply_request = json.dumps(runner.requests()[runner.ops().index("apply")])
    assert JOB in apply_request and SID in apply_request and OWN in apply_request


def test_every_call_has_the_documented_sixty_second_limit():
    """Section B: time out after 60 s (the default runner then kills the process)."""
    assert {timeout for _, _, timeout in _run_every_operation().calls} == {60}


def _script():
    runner = _run_every_operation()
    encoded = runner.calls[0][0][5]
    return encoded, base64.b64decode(encoded).decode("utf-16-le")


def test_the_constant_script_has_no_placeholders_and_no_dynamic_evaluation():
    """Unit 3: the script constant has no format placeholders; invariant 6: no
    Invoke-Expression; the data comes from one environment variable."""
    _, text = _script()
    assert "$env:" + REQUEST_VAR in text
    assert not re.search(r"(?<![\]\)\w])\{\d+\}|\{[A-Za-z_]\w*\}|%[sdr]\b", text), (
        "format placeholder"
    )
    assert not re.search(r"invoke-expression|\biex\b|\[scriptblock\]::create", text, re.I)
    assert not re.search(r"\bstart-process\b|\bcmd(\.exe)?\b|\bInvoke-Command\b", text, re.I)


def test_the_script_removes_rules_only_by_exact_name_after_the_strict_pattern():
    """Unit 12 / invariant 9: no bulk or wildcard removal; names are matched against the
    anchored pattern and the scope is compared exactly."""
    _, text = _script()
    removals = [line for line in text.splitlines() if "Remove-NetFirewallRule" in line]
    assert removals, "the script never removes anything"
    for line in removals:
        assert "-Name" in line and not re.search(r"-All\b|-Group\b|-DisplayName\b", line), line
    assert "^UDCS-gang-" in text
    assert "UDCS-gang-evil" not in text


def _script_role_table(text):
    pairs = re.findall(r"'([a-z0-9-]+)'\s*=\s*@\('(\w+)',\s*'(\w+)',\s*'(\w+)'\)", text)
    return {role: (d, a, p) for role, d, a, p in pairs}


def test_the_scripts_role_table_equals_the_python_one():
    """Second layer: the script derives direction, action and protocol from the role."""
    _, text = _script()
    assert _script_role_table(text) == fw.ROLE_SPECS
    assert set(fw.ROLE_SPECS) == set(ROLES)


def test_the_scripts_name_pattern_accepts_exactly_the_python_roles():
    _, text = _script()
    match = re.search(r"\(\?<role>([a-z0-9|-]+)\)", text)
    assert match and set(match.group(1).split("|")) == set(ROLES)


def test_the_script_checks_the_requests_shape_against_the_role_and_needs_remote_addresses():
    _, text = _script()
    assert "$RoleSpec[$m.Groups['role'].Value]" in text
    assert "'role mismatch'" in text
    assert re.search(r"\$ra\.Count -lt 1\) \{ throw 'remote addresses required' \}", text)
    assert "'bad direction'" not in text  # derived now, not whitelisted from the request


@pytest.mark.parametrize("role", ROLES)
def test_every_built_rule_has_the_shape_its_role_dictates_and_remote_addresses(role):
    view = _by_role(_views())[role]
    direction, action, protocol = fw.ROLE_SPECS[role]
    assert (view["direction"], view["action"], view["protocol"]) == (direction, action, protocol)
    assert view["remote_addresses"], "a rule without remote addresses would mean Any"


def test_the_script_has_a_read_operation_over_the_active_store():
    _, text = _script()
    assert "$op -ceq 'read'" in text
    assert "Op-Read" in text
    status_part = text[text.index("function Op-Status") : text.index("$out = [ordered]")]
    assert "DefaultInboundAction" in status_part and "PrefixLength" in status_part


def test_the_script_accepts_only_single_host_remote_addresses_in_allow_rules():
    """S1: a range or a prefix in an allow rule would open more than the peers."""
    _, text = _script()
    assert re.search(
        r"\$m\.Groups\['role'\]\.Value -ceq 'in-allow' -or \$m\.Groups\['role'\]\.Value -ceq "
        r"'out-allow'",
        text,
    )
    assert "$a.Contains('-') -or $a.Contains('/')" in text
    assert "'allow rules take single host addresses only'" in text


def test_the_script_requires_the_full_role_set_with_blocks_before_allows():
    """S2: a partial apply (an allow without its blocks) is refused by the script itself."""
    _, text = _script()
    assert "$order.Count -ne $RoleSpec.Count" in text
    assert "'incomplete role set'" in text
    assert "'allow before block'" in text
    assert text.index("'allow before block'") < text.index("New-NetFirewallRule @p")


def _uninstall_regex():
    path = (
        Path(__file__).resolve().parents[2] / "infrastructure" / "windows" / "uninstall-agent.ps1"
    )
    match = re.search(r"\$gangRuleName = '([^']+)'", path.read_text(encoding="utf-8"))
    assert match, "the uninstaller has no rule-name pattern"
    return match.group(1)


def test_the_uninstaller_pattern_matches_every_role_and_rejects_decoys():
    """N5: an uninstaller that misses a role would leave a block rule behind."""
    pattern = re.compile(_uninstall_regex().replace(r"\z", r"\Z"))
    scope, job = "a1b2c3d4", str(uuid.uuid4())
    for role in fw.ROLES:
        assert pattern.match(f"UDCS-gang-{scope}-{job}-3-{role}"), role
    for decoy in (
        f"UDCS-gang-{scope}-{job}-3-out-icmp",
        f"UDCS-gang-{scope}-{job}-3-in-allow\n",
        f"UDCS-gang-{scope}-{job}-0-in-allow",
        f"UDCS-gang-{scope}-{job}-3-IN-ALLOW",
        f"UDCS-gang-{scope}-{job}-3-in-allow-x",
        f"Other-gang-{scope}-{job}-3-in-allow",
    ):
        assert not pattern.match(decoy), decoy


# The pin is taken from the reviewed script. Until the security review of the script has
# happened this is empty and the test fails on purpose: a script change must be a
# reviewed change (design section B: "its encoding is pinned by a hash").
PINNED_SCRIPT_SHA256 = "28f8e058ca4f4e84acb0218dff566ac32882efb7def9262363fbf73f24b96c60"


def test_the_encoded_script_matches_the_reviewed_hash():
    encoded, _ = _script()
    digest = hashlib.sha256(encoded.encode("ascii")).hexdigest()
    assert PINNED_SCRIPT_SHA256, (
        "no reviewed hash is pinned yet; after the script review set PINNED_SCRIPT_SHA256 = "
        f"{digest!r} in node_agent/tests/test_firewall_rules.py"
    )
    assert digest == PINNED_SCRIPT_SHA256


# -- unit 4: runner failures ------------------------------------------------------------------

FAILURES = {
    "timeout": lambda r: fw.RunnerResult(returncode=None, timed_out=True),
    "non-zero-exit": lambda r: fw.RunnerResult(returncode=1, stdout=b""),
    "non-zero-exit-with-ok-json": lambda r: _result({"ok": True}, returncode=5),
    "killed-no-code": lambda r: fw.RunnerResult(returncode=None, stdout=b'{"ok": true}'),
    "malformed-json": lambda r: _result(b"this is { not json"),
    "not-an-object": lambda r: _result(b"[1, 2, 3]"),
    "empty-output": lambda r: _result(b""),
    "oversize-output": lambda r: _result(
        b'{"ok": true, "pad": "' + b"x" * (64 * 1024 + 10) + b'"}'
    ),
    "truncated-flag": lambda r: _result({"ok": True}, truncated=True),
    "ok-false": lambda r: _result({"ok": False, "error": "Access is denied"}),
    "ok-missing": lambda r: _result({"error": "no ok"}),
    "ok-is-a-string": lambda r: _result({"ok": "true"}),
}


@pytest.mark.parametrize("op", ["status", "apply", "remove_job", "sweep"])
@pytest.mark.parametrize("failure", sorted(FAILURES))
def test_every_runner_failure_is_a_gang_network_error(op, failure):
    """Unit 4. (That the default runner really kills a timed-out process is exercised by
    the elevated tests; here the backend must only surface it.)"""
    fb = fw.PowerShellFirewall(FakeRunner(behaviour=FAILURES[failure]))
    with pytest.raises(GangNetworkError):
        _calls(fb)[op]()


def _partial(request):
    if _op(request) != "apply":
        return {"ok": True, "removed": []}
    return {"ok": True, "rules": _views()[:-1]}


def _wrong_package(request):
    if _op(request) != "apply":
        return {"ok": True, "removed": []}
    views = _views()
    views[0]["package"] = "S-1-15-2-9-9-9-9-9-9-9"
    return {"ok": True, "rules": views}


def _not_a_list(request):
    return {"ok": True, "rules": "nothing", "removed": []}


def _nothing(request):
    return {"ok": True, "rules": [], "removed": []}


@pytest.mark.parametrize(
    "behaviour",
    [_partial, _wrong_package, _not_a_list, _nothing],
    ids=["partial", "wrong-package", "malformed-readback", "nothing-read-back"],
)
def test_a_bad_readback_fails_the_apply_and_removes_what_was_created(behaviour):
    """Unit 4 (partial apply) and section B: a mismatch removes the rules."""
    runner = FakeRunner(behaviour=behaviour)
    with pytest.raises(GangNetworkError):
        fw.PowerShellFirewall(runner).apply(_rules())
    ops = runner.ops()
    assert ops[0] == "apply" and any("remove" in o for o in ops[1:]), ops
    assert JOB in json.dumps(runner.requests()[-1])  # the removal names this job


def test_a_failed_apply_still_raises_when_the_cleanup_also_fails():
    def behaviour(request):
        if _op(request) == "apply":
            return {"ok": True, "rules": _views()[:-1]}
        return {"ok": False, "error": "locked"}

    runner = FakeRunner(behaviour=behaviour)
    with pytest.raises(GangNetworkError):
        fw.PowerShellFirewall(runner).apply(_rules())


def test_a_failed_apply_never_removes_the_rules_of_a_still_registered_attempt():
    """M1: the cleanup after a failed apply must not delete rules a registered rank needs."""
    runner = FakeRunner(behaviour=_partial)
    asked = []

    def protected(job_id, attempt):
        asked.append((job_id, attempt))
        return True

    with pytest.raises(GangNetworkError):
        fw.PowerShellFirewall(runner).apply(_rules(), protected=protected)
    assert asked == [(JOB, 2)]
    assert runner.ops() == ["apply"], "no removal while the attempt is registered"


def test_a_failed_apply_still_cleans_up_when_the_attempt_is_not_registered():
    runner = FakeRunner(behaviour=_partial)
    with pytest.raises(GangNetworkError):
        fw.PowerShellFirewall(runner).apply(_rules(), protected=lambda job, attempt: False)
    assert runner.ops() == ["apply", "remove_job"]


# -- verify: re-reading the enforced rules of a registered rank ----------


def test_verify_reads_the_active_store_for_exactly_this_job_and_attempt():
    runner = FakeRunner()
    fw.PowerShellFirewall(runner).verify(_rules())
    [request] = runner.requests()
    assert request["op"] == "read"
    assert (request["scope"], request["job_id"], request["attempt"]) == (SCOPE, JOB, 2)


@pytest.mark.parametrize(
    "mutate",
    [
        _drop_last,
        _empty,
        _on("in-block", "package", ""),
        _flip("in-allow", "action", "Allow", "Block"),
    ],
    ids=["missing-rule", "nothing", "package-removed", "allow-became-block"],
)
def test_verify_raises_a_mismatch_when_the_enforced_rules_differ(mutate):
    readback = _views()
    mutate(readback)
    with pytest.raises(fw.ReadbackMismatch):
        fw.PowerShellFirewall(FakeRunner(readback=readback)).verify(_rules())


def test_verify_refuses_an_extra_rule_of_this_attempt():
    readback = _views()
    extra = copy.deepcopy(readback[0])
    extra["name"] = extra["name"].replace("in-block", "in-udp")
    readback.append(extra)  # same name as an existing rule: appears twice
    with pytest.raises(fw.ReadbackMismatch):
        fw.PowerShellFirewall(FakeRunner(readback=readback)).verify(_rules())


def test_a_failure_to_read_is_not_a_mismatch():
    runner = FakeRunner(behaviour=lambda r: fw.RunnerResult(returncode=None, timed_out=True))
    with pytest.raises(GangNetworkError) as caught:
        fw.PowerShellFirewall(runner).verify(_rules())
    assert not isinstance(caught.value, fw.ReadbackMismatch)


def test_icmp_rules_read_back_with_numeric_protocols_are_accepted():
    readback = _views()
    _by_role(readback)["out-icmp4"]["protocol"] = "1"
    _by_role(readback)["out-icmp6"]["protocol"] = "58"
    fw.verify_readback(_rules(), readback)


def test_a_removal_reply_naming_a_foreign_rule_is_refused():
    """Invariant 9: the agent only ever reports removing rules of the documented shape."""
    runner = FakeRunner(behaviour=lambda r: {"ok": True, "removed": ["Core Networking - DNS"]})
    with pytest.raises(GangNetworkError):
        fw.PowerShellFirewall(runner).sweep(SCOPE)


def test_a_healthy_apply_makes_one_runner_call_and_returns():
    runner = FakeRunner()
    fw.PowerShellFirewall(runner).apply(_rules())
    assert runner.ops() == ["apply"]


# -- status (section B, invariant 10) -------------------------------------------------------------


def _status_with(mutate):
    wire = copy.deepcopy(WIRE_STATUS)
    mutate(wire)
    runner = FakeRunner(behaviour=lambda r: {"ok": True, "status": wire})
    return fw.PowerShellFirewall(runner).status()


def test_a_healthy_status_has_no_problems():
    assert _status_with(lambda w: None).problems() == []


@pytest.mark.parametrize(
    "mutate",
    [
        pytest.param(lambda w: w.update(service="Stopped"), id="mpssvc-stopped"),
        pytest.param(lambda w: w.update(service=""), id="mpssvc-unknown"),
        pytest.param(lambda w: w["profiles"][1].update(enabled="False"), id="private-disabled"),
        pytest.param(lambda w: w["profiles"][0].update(enabled="False"), id="domain-disabled"),
        pytest.param(lambda w: w["profiles"][2].update(enabled="False"), id="public-disabled"),
        pytest.param(lambda w: w["profiles"].pop(), id="profile-missing"),
        pytest.param(
            lambda w: w["profiles"][1].update(allow_local_rules="False"), id="local-rules-ignored"
        ),
        pytest.param(lambda w: w.update(language_mode="ConstrainedLanguage"), id="constrained"),
        pytest.param(lambda w: w.update(dynamic_tcp=None), id="no-dynamic-range"),
        pytest.param(
            lambda w: w["profiles"][1].update(default_inbound="Allow"), id="private-allows-inbound"
        ),
        pytest.param(
            lambda w: w["profiles"][2].update(default_inbound="NotConfigured"),
            id="public-inbound-not-configured",
        ),
        pytest.param(lambda w: w["profiles"][0].pop("default_inbound"), id="inbound-unknown"),
    ],
)
def test_an_unsafe_firewall_state_is_reported_as_a_problem(mutate):
    """Invariant 10 (fail closed); the control above proves the baseline is clean."""
    assert _status_with(mutate).problems()


def test_the_status_carries_each_addresss_prefix_length():
    status = _status_with(lambda w: None)
    assert [(a.ip, a.prefix) for a in status.addresses] == [(OWN, 24)]
    nope = _status_with(lambda w: w["addresses"][0].pop("prefix"))
    assert nope.addresses[0].prefix is None
    junk = _status_with(lambda w: w["addresses"][0].update(prefix=999))
    assert junk.addresses[0].prefix is None


def test_a_public_gang_interface_is_visible_in_the_status():
    public = {"ip": OWN, "category": "Public"}
    status = _status_with(lambda w: w["addresses"].__setitem__(0, public))
    assert status.category_of(OWN) == "Public"
    assert _status_with(lambda w: None).category_of(OWN) == "Private"
    assert _status_with(lambda w: None).category_of("10.9.9.9") is None
