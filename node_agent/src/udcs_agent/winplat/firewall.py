"""Windows Firewall rules for gang ranks (M6c, docs/design/m6c-gang-network.md).

Everything here is importable and testable on any platform: the rules are plain data, and
the only code that touches Windows is the default runner (a PowerShell 5.1 child process).

How request data stays data:
- The child's command line is a constant: an absolute System32 `powershell.exe`,
  `-NoProfile -NonInteractive` and `-EncodedCommand` of the constant script below. No
  value from a job, a peer or the network is ever placed in argv or in the script text.
- The request travels as JSON in one environment variable (UDCS_FW_REQUEST); the child
  gets only that variable plus SystemRoot, windir, TEMP and PSModulePath.
- Python validates every value (UUID, attempt, addresses, ports, package SID, scope); the
  script validates each again against a whitelist before it becomes a typed parameter.
  The script never uses Invoke-Expression and builds no code from the request.

Rules are created in the PersistentStore and read back from the ActiveStore (what the
firewall actually enforces, after any Group Policy). Python compares the read-back with
what it intended; any difference is an error and the caller removes the rules.

Nothing here has been run against a real firewall yet: see the M6c experiments (E4, E10,
E12) that gate GANG_NETWORK_ENABLED.
"""

# ruff: noqa: E501  (the constant PowerShell script has long lines)
from __future__ import annotations

import base64
import ipaddress
import json
import logging
import ntpath
import re
import subprocess
import sys
import threading
import uuid
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

logger = logging.getLogger(__name__)

RULE_GROUP = "UDCS gang network"
RULE_PREFIX = "UDCS-gang-"
# role -> (direction, action, protocol): the one table both layers derive a rule's shape from
# (the constant script carries a copy and a test keeps the two equal). Creation order: every
# block before any allow.
ROLE_SPECS: dict[str, tuple[str, str, str]] = {
    "in-block": ("Inbound", "Block", "Any"),
    "out-block": ("Outbound", "Block", "Any"),
    "out-ports": ("Outbound", "Block", "TCP"),
    "out-udp": ("Outbound", "Block", "UDP"),
    "out-icmp4": ("Outbound", "Block", "ICMPv4"),
    "out-icmp6": ("Outbound", "Block", "ICMPv6"),
    "in-ports": ("Inbound", "Block", "TCP"),
    "in-udp": ("Inbound", "Block", "UDP"),
    "in-allow": ("Inbound", "Allow", "TCP"),
    "out-allow": ("Outbound", "Allow", "TCP"),
}
ROLES = tuple(ROLE_SPECS)
# What a rank's interface may be: Unknown (no connection profile) and Public are refused.
ELIGIBLE_CATEGORIES = ("Private", "DomainAuthenticated")
_UUID_RE = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
# `\Z`, not `$`: `$` would also accept a trailing newline.
RULE_NAME_RE = re.compile(
    rf"^UDCS-gang-(?P<scope>[0-9a-f]{{8}})-(?P<job>{_UUID_RE})-(?P<attempt>[1-9][0-9]{{0,9}})"
    rf"-(?P<role>{'|'.join(ROLES)})\Z"
)
SCOPE_RE = re.compile(r"^[0-9a-f]{8}\Z")
SID_RE = re.compile(r"^S-1-15-2(-\d{1,10}){7}\Z", re.ASCII)
MAX_ATTEMPT = 10**9
MAX_OUTPUT_BYTES = 64 * 1024
MAX_REQUEST_CHARS = 30_000  # an environment variable holds at most 32767
TIMEOUT_SECONDS = 60.0
REQUEST_VARIABLE = "UDCS_FW_REQUEST"
_ALL_PORTS = (1, 65535)


class GangNetworkError(Exception):
    """The per-rank network confinement could not be set up, verified or removed."""


class ReadbackMismatch(GangNetworkError):
    """The rules the firewall enforces are not the intended ones (as opposed to a failure
    to read them at all)."""


# -- validation (the first of two layers; the script re-checks) -------------------------------


def validate_scope(scope: object) -> str:
    if not isinstance(scope, str) or not SCOPE_RE.match(scope):
        raise GangNetworkError("invalid agent scope")
    return scope


def validate_job_id(job_id: object) -> str:
    """A canonical, lower-case UUID string (nothing else is ever placed in a rule name)."""
    if isinstance(job_id, str):
        try:
            if str(uuid.UUID(job_id)) == job_id:
                return job_id
        except ValueError:
            pass
    raise GangNetworkError("invalid job id")


def validate_attempt(attempt: object) -> int:
    if isinstance(attempt, bool) or not isinstance(attempt, int):
        raise GangNetworkError("invalid gang attempt")
    if not 1 <= attempt <= MAX_ATTEMPT:
        raise GangNetworkError("invalid gang attempt")
    return attempt


def validate_package_sid(sid: object) -> str:
    if not isinstance(sid, str) or not SID_RE.match(sid):
        raise GangNetworkError("invalid package SID")
    return sid


def normalize_ip(value: object) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """A bare IP address; IPv4-mapped IPv6 becomes IPv4. No zone ids, ports or names."""
    if isinstance(value, ipaddress.IPv4Address | ipaddress.IPv6Address):
        address = value
    elif isinstance(value, str) and value.isascii() and "%" not in value:
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            raise GangNetworkError("invalid IP address") from None
    else:
        raise GangNetworkError("invalid IP address")
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        return address.ipv4_mapped
    return address


def check_peer_address(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> None:
    """A peer is a unicast host address: never loopback, unspecified, multicast,
    broadcast, link-local or reserved."""
    broadcast = isinstance(address, ipaddress.IPv4Address) and address == ipaddress.IPv4Address(
        "255.255.255.255"
    )
    if (
        broadcast
        or address.is_loopback
        or address.is_unspecified
        or address.is_multicast
        or address.is_link_local
        or address.is_reserved
    ):
        raise GangNetworkError("peer address is not a unicast host address")


def _text(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str:
    return str(address)


# -- address and port arithmetic --------------------------------------------------------------


def _range_text(first: int, last: int, version: int) -> str:
    cls = ipaddress.IPv4Address if version == 4 else ipaddress.IPv6Address
    if first == last:
        return str(cls(first))
    return f"{cls(first)}-{cls(last)}"


def complement_ranges(peers: Iterable[object]) -> list[str]:
    """Every IPv4 and IPv6 address except `peers`, as `first-last` range strings (a single
    address as itself), IPv4 first, each family in ascending order. Together with the
    peers they cover both address spaces exactly once. IPv4-mapped IPv6 peers count as
    their IPv4 address. A family with no peer yields its whole space."""
    points: dict[int, set[int]] = {4: set(), 6: set()}
    for peer in peers:
        address = normalize_ip(peer)
        points[address.version].add(int(address))
    out: list[str] = []
    for version, top in ((4, 2**32 - 1), (6, 2**128 - 1)):
        cursor = 0
        for point in sorted(points[version]):
            if point > cursor:
                out.append(_range_text(cursor, point - 1, version))
            cursor = point + 1
        if cursor <= top:
            out.append(_range_text(cursor, top, version))
    return out


def _merge_ports(ports: Iterable[int | tuple[int, int]]) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    for item in ports:
        if isinstance(item, tuple) and len(item) == 2:
            low, high = item
        else:
            low = high = item  # type: ignore[assignment]
        if (
            type(low) is not int
            or type(high) is not int
            or not (_ALL_PORTS[0] <= low <= high <= _ALL_PORTS[1])
        ):
            raise GangNetworkError("invalid port range")
        spans.append((low, high))
    spans.sort()
    merged: list[tuple[int, int]] = []
    for low, high in spans:
        if merged and low <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(merged[-1][1], high))
        else:
            merged.append((low, high))
    return merged


def _port_texts(spans: Iterable[tuple[int, int]]) -> tuple[str, ...]:
    return tuple(str(a) if a == b else f"{a}-{b}" for a, b in spans)


def _complement_ports(spans: list[tuple[int, int]]) -> list[tuple[int, int]]:
    out: list[tuple[int, int]] = []
    cursor = _ALL_PORTS[0]
    for low, high in spans:
        if low > cursor:
            out.append((cursor, low - 1))
        cursor = high + 1
    if cursor <= _ALL_PORTS[1]:
        out.append((cursor, _ALL_PORTS[1]))
    return out


# -- rules ------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Rule:
    """One firewall rule as intended (or as read back). Address and port tuples are in
    PowerShell's notation; empty means Any."""

    name: str
    direction: str  # Inbound | Outbound
    action: str  # Allow | Block
    protocol: str  # Any | TCP | UDP | ICMPv4 | ICMPv6
    package: str
    remote_addresses: tuple[str, ...] = ()
    local_addresses: tuple[str, ...] = ()
    remote_ports: tuple[str, ...] = ()
    local_ports: tuple[str, ...] = ()
    profile: str = "Any"
    enabled: bool = True
    group: str = RULE_GROUP

    def to_wire(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "direction": self.direction,
            "action": self.action,
            "protocol": self.protocol,
            "package": self.package,
            "remote_addresses": list(self.remote_addresses),
            "local_addresses": list(self.local_addresses),
            "remote_ports": list(self.remote_ports),
            "local_ports": list(self.local_ports),
            "profile": self.profile,
            "enabled": self.enabled,
            "group": self.group,
        }

    @classmethod
    def from_mapping(cls, item: Mapping[str, Any]) -> Rule:
        """Read back from the script's JSON. Lenient: nothing is trusted or validated here;
        verify_readback compares it with what was intended."""

        def texts(key: str) -> tuple[str, ...]:
            value = item.get(key)
            if value is None:
                return ()
            if isinstance(value, str):
                return (value,)
            return tuple(str(v) for v in value)

        enabled = item.get("enabled")
        return cls(
            name=str(item.get("name", "")),
            direction=str(item.get("direction", "")),
            action=str(item.get("action", "")),
            protocol=str(item.get("protocol", "")),
            package=str(item.get("package", "")),
            remote_addresses=texts("remote_addresses"),
            local_addresses=texts("local_addresses"),
            remote_ports=texts("remote_ports"),
            local_ports=texts("local_ports"),
            profile=str(item.get("profile", "")),
            enabled=enabled is True or str(enabled).lower() == "true",
            group=str(item.get("group", "")),
        )


def rule_name(scope: str, job_id: str, attempt: int, role: str) -> str:
    if role not in ROLES:
        raise GangNetworkError("invalid rule role")
    parts = (validate_scope(scope), validate_job_id(job_id), str(validate_attempt(attempt)), role)
    return RULE_PREFIX + "-".join(parts)


def build_rule_set(
    scope: str,
    job_id: str,
    attempt: int,
    package_sid: str,
    own: object,
    peers: Sequence[object],
    ports: Iterable[int | tuple[int, int]],
) -> list[Rule]:
    """The ten package-scoped rules of one rank of one gang attempt, in creation order:
    the eight blocks first, then the two allows (a rule set that fails half-way leaves a
    confining prefix, never an opening one). Other IP protocols to peers are blocked only
    for ICMPv4/ICMPv6 (a rule has one protocol); inbound non-TCP traffic is stopped by the
    profiles' default inbound action, which readiness requires to be Block.

    `own` is this rank's gang address (it must be one of `peers`); `peers` are all ranks'
    addresses; `ports` are the allowed ports (ints or inclusive `(low, high)` pairs): the
    gang port range plus the local dynamic TCP range.
    """
    sid = validate_package_sid(package_sid)
    own_ip = normalize_ip(own)
    peer_ips = [normalize_ip(p) for p in peers]
    for address in peer_ips:
        check_peer_address(address)
    if len(set(peer_ips)) != len(peer_ips):
        raise GangNetworkError("duplicate peer address")
    if own_ip not in peer_ips:
        raise GangNetworkError("own address is not one of the peers")
    allowed = _merge_ports(ports)
    denied = _complement_ports(allowed)
    if not allowed or not denied:
        raise GangNetworkError("the allowed ports must be a non-empty proper subset")
    peer_text = tuple(_text(a) for a in sorted(peer_ips, key=lambda a: (a.version, int(a))))
    blocked = tuple(complement_ranges(peer_ips))
    allowed_text, denied_text = _port_texts(allowed), _port_texts(denied)

    def make(role: str, direction: str, action: str, protocol: str, **fields: Any) -> Rule:
        return Rule(
            name=rule_name(scope, job_id, attempt, role),
            direction=direction,
            action=action,
            protocol=protocol,
            package=sid,
            **fields,
        )

    return [
        make("in-block", "Inbound", "Block", "Any", remote_addresses=blocked),
        make("out-block", "Outbound", "Block", "Any", remote_addresses=blocked),
        make(
            "out-ports",
            "Outbound",
            "Block",
            "TCP",
            remote_addresses=peer_text,
            remote_ports=denied_text,
        ),
        make("out-udp", "Outbound", "Block", "UDP", remote_addresses=peer_text),
        make("out-icmp4", "Outbound", "Block", "ICMPv4", remote_addresses=peer_text),
        make("out-icmp6", "Outbound", "Block", "ICMPv6", remote_addresses=peer_text),
        make(
            "in-ports",
            "Inbound",
            "Block",
            "TCP",
            remote_addresses=peer_text,
            local_ports=denied_text,
        ),
        make("in-udp", "Inbound", "Block", "UDP", remote_addresses=peer_text),
        make(
            "in-allow",
            "Inbound",
            "Allow",
            "TCP",
            remote_addresses=peer_text,
            local_addresses=(_text(own_ip),),
            local_ports=allowed_text,
        ),
        make(
            "out-allow",
            "Outbound",
            "Allow",
            "TCP",
            remote_addresses=peer_text,
            remote_ports=allowed_text,
        ),
    ]


# -- read-back comparison ---------------------------------------------------------------------


def _address_set(tokens: Iterable[str]) -> frozenset[tuple[int, int, int]] | None:
    """Addresses as merged (family, first, last) intervals, so `10.0.0.0/255.0.0.0`,
    `10.0.0.0/8` and `10.0.0.0-10.255.255.255` compare equal. None = Any."""
    spans: list[tuple[int, int, int]] = []
    texts = [t.strip() for t in tokens]
    if not texts or any(t.lower() == "any" for t in texts):
        return None
    for token in texts:
        try:
            if "-" in token:
                first, last = (normalize_ip(part.strip()) for part in token.split("-", 1))
                if first.version != last.version or int(first) > int(last):
                    raise GangNetworkError("bad range")
                spans.append((first.version, int(first), int(last)))
            elif "/" in token:
                network = ipaddress.ip_network(token, strict=False)
                spans.append(
                    (network.version, int(network.network_address), int(network.broadcast_address))
                )
            else:
                address = normalize_ip(token)
                spans.append((address.version, int(address), int(address)))
        except (ValueError, GangNetworkError):
            raise GangNetworkError(f"unreadable address in read-back: {token[:60]!r}") from None
    spans.sort()
    merged: list[tuple[int, int, int]] = []
    for family, first, last in spans:
        if merged and merged[-1][0] == family and first <= merged[-1][2] + 1:
            merged[-1] = (family, merged[-1][1], max(merged[-1][2], last))
        else:
            merged.append((family, first, last))
    return frozenset(merged)


def _port_set(tokens: Iterable[str]) -> frozenset[tuple[int, int]] | None:
    texts = [t.strip() for t in tokens]
    if not texts or any(t.lower() == "any" for t in texts):
        return None
    spans: list[int | tuple[int, int]] = []
    for token in texts:
        match = re.fullmatch(r"(\d{1,5})(?:-(\d{1,5}))?", token)
        if match is None:
            raise GangNetworkError(f"unreadable port in read-back: {token[:30]!r}")
        low = int(match.group(1))
        spans.append((low, int(match.group(2))) if match.group(2) else low)
    return frozenset(_merge_ports(spans))


_PROTOCOLS = {
    "6": "tcp",
    "17": "udp",
    "1": "icmpv4",
    "58": "icmpv6",
    "256": "any",
    "any": "any",
    "tcp": "tcp",
    "udp": "udp",
    "icmpv4": "icmpv4",
    "icmpv6": "icmpv6",
}


def _profile_is_any(profile: str) -> bool:
    parts = {p.strip().lower() for p in profile.split(",") if p.strip()}
    return parts == {"any"} or parts == {"domain", "private", "public"}


def verify_readback(expected: Sequence[Rule], actual: Sequence[Rule | Mapping[str, Any]]) -> None:
    """Raise GangNetworkError unless the enforced rules are exactly the intended ones:
    same names (none missing, none extra, none twice), and for each the same direction,
    action, protocol, package, profile (Any), enabled state, group, address set and port
    set. Address and port notations are compared by value, not by text."""
    found = [r if isinstance(r, Rule) else Rule.from_mapping(r) for r in actual]
    names = [r.name for r in found]
    if len(set(names)) != len(names):
        raise ReadbackMismatch("read-back: a rule appears more than once")
    by_name = {r.name: r for r in found}
    want = {r.name: r for r in expected}
    if set(by_name) != set(want):
        raise ReadbackMismatch("read-back: the set of rules differs from the intended set")
    for name, rule in want.items():
        got = by_name[name]
        problem = _difference(rule, got)
        if problem:
            raise ReadbackMismatch(f"read-back: rule {name[-12:]}: {problem}")


def _difference(rule: Rule, got: Rule) -> str | None:
    if got.direction.lower() != rule.direction.lower():
        return "direction differs"
    if got.action.lower() != rule.action.lower():
        return "action differs"
    if _PROTOCOLS.get(got.protocol.strip().lower()) != _PROTOCOLS[rule.protocol.lower()]:
        return "protocol differs"
    if got.package.strip().upper() != rule.package.upper():
        return "package differs"
    if not _profile_is_any(got.profile):
        return "profile is not Any"
    if not got.enabled:
        return "rule is not enabled"
    if got.group != rule.group:
        return "group differs"
    if _address_set(got.remote_addresses) != _address_set(rule.remote_addresses):
        return "remote addresses differ"
    if _address_set(got.local_addresses) != _address_set(rule.local_addresses):
        return "local addresses differ"
    if _port_set(got.remote_ports) != _port_set(rule.remote_ports):
        return "remote ports differ"
    if _port_set(got.local_ports) != _port_set(rule.local_ports):
        return "local ports differ"
    return None


# -- status -----------------------------------------------------------------------------------

PROFILE_NAMES = ("Domain", "Private", "Public")


@dataclass(frozen=True)
class LocalAddress:
    ip: str
    category: str  # Public | Private | DomainAuthenticated | Unknown
    prefix: int | None = None  # prefix length of the address' subnet


@dataclass(frozen=True)
class FirewallStatus:
    profiles: dict[str, dict[str, str]] = field(default_factory=dict)
    service: str = ""
    addresses: tuple[LocalAddress, ...] = ()
    dynamic_tcp: tuple[int, int] | None = None  # (first, last) port
    language_mode: str = ""
    ps_version: str = ""

    def problems(self) -> list[str]:
        """Why this node cannot confine a gang (empty: it can). Fails closed."""
        out: list[str] = []
        for name in PROFILE_NAMES:
            profile = self.profiles.get(name)
            if profile is None or profile.get("enabled", "").lower() != "true":
                out.append(f"firewall profile {name} is not enabled")
            elif profile.get("allow_local_rules", "").lower() == "false":
                out.append(f"profile {name} ignores local firewall rules (Group Policy)")
            if profile is not None and profile.get("default_inbound", "").lower() != "block":
                out.append(f"profile {name} does not block inbound traffic by default")
        if self.service.lower() != "running":
            out.append("the Windows Defender Firewall service (mpssvc) is not running")
        if self.language_mode != "FullLanguage":
            out.append("PowerShell is not in full language mode")
        if self.dynamic_tcp is None:
            out.append("the dynamic TCP port range is unknown")
        return out

    def category_of(self, ip: str) -> str | None:
        wanted = normalize_ip(ip)
        for item in self.addresses:
            try:
                if normalize_ip(item.ip) == wanted:
                    return item.category
            except GangNetworkError:
                continue
        return None

    @classmethod
    def from_wire(cls, data: Mapping[str, Any]) -> FirewallStatus:
        profiles = {
            str(p.get("name")): {k: str(v) for k, v in p.items()}
            for p in data.get("profiles", [])
            if isinstance(p, Mapping)
        }

        def prefix_of(item: Mapping[str, Any]) -> int | None:
            value = item.get("prefix")
            if isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= 128:
                return value
            return None

        addresses = tuple(
            LocalAddress(str(a.get("ip", "")), str(a.get("category", "Unknown")), prefix_of(a))
            for a in data.get("addresses", [])
            if isinstance(a, Mapping)
        )
        dynamic = data.get("dynamic_tcp")
        span: tuple[int, int] | None = None
        if isinstance(dynamic, Mapping):
            try:
                start, count = int(dynamic["start"]), int(dynamic["count"])
                if 1 <= start and count >= 1 and start + count - 1 <= 65535:
                    span = (start, start + count - 1)
            except (KeyError, TypeError, ValueError):
                span = None
        return cls(
            profiles=profiles,
            service=str(data.get("service", "")),
            addresses=addresses,
            dynamic_tcp=span,
            language_mode=str(data.get("language_mode", "")),
            ps_version=str(data.get("ps_version", "")),
        )


# -- the constant script ----------------------------------------------------------------------
#
# ASCII only. No placeholder: nothing is ever formatted into it. It reads one JSON request
# from the UDCS_FW_REQUEST environment variable and prints one JSON object. Every field is
# re-validated against a whitelist before it becomes a typed parameter.

SCRIPT = r"""
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
$Group = 'UDCS gang network'
$h = '[0-9a-f]'
$Scope8 = $h * 8
$JobPat = $Scope8 + '-' + ($h * 4) + '-' + ($h * 4) + '-' + ($h * 4) + '-' + ($h * 12)
$NameRe = '^UDCS-gang-(?<scope>' + $Scope8 + ')-(?<job>' + $JobPat + ')-(?<att>[1-9][0-9]{0,9})-(?<role>in-block|out-block|out-ports|out-udp|out-icmp4|out-icmp6|in-ports|in-udp|in-allow|out-allow)\z'
$SidRe = '^S-1-15-2' + ('(-[0-9]{1,10})' * 7) + '\z'
$ScopeRe = '^' + $Scope8 + '\z'
$JobRe = '^' + $JobPat + '\z'
$RoleSpec = @{
  'in-block' = @('Inbound', 'Block', 'Any'); 'out-block' = @('Outbound', 'Block', 'Any')
  'out-ports' = @('Outbound', 'Block', 'TCP'); 'out-udp' = @('Outbound', 'Block', 'UDP')
  'out-icmp4' = @('Outbound', 'Block', 'ICMPv4'); 'out-icmp6' = @('Outbound', 'Block', 'ICMPv6')
  'in-ports' = @('Inbound', 'Block', 'TCP'); 'in-udp' = @('Inbound', 'Block', 'UDP')
  'in-allow' = @('Inbound', 'Allow', 'TCP'); 'out-allow' = @('Outbound', 'Allow', 'TCP')
}
$AddrRe = '^[0-9a-fA-F:.\-/]{1,120}\z'
$PortRe = '^[0-9]{1,5}(-[0-9]{1,5})?\z'
function ParseName([string]$n) {
  $m = [regex]::Match($n, $NameRe)
  if ($m.Success) { return $m }
  return $null
}
function Lst($v) {
  if ($null -eq $v) { return @() }
  return @($v | ForEach-Object { [string]$_ })
}
function CheckList($v, [string]$re, [int]$max) {
  # @(): a function's one-item array comes back as a bare value (no .Count under StrictMode)
  $l = @(Lst $v)
  if ($l.Count -gt $max) { throw 'list too long' }
  foreach ($i in $l) {
    if ($i -cnotmatch $re) { throw 'bad list item' }
  }
  return $l
}
function Find([string]$pattern, [string]$store) {
  try { return @(Get-NetFirewallRule -Name $pattern -PolicyStore $store) }
  catch {
    if ($_.CategoryInfo.Category -eq 'ObjectNotFound') { return @() }
    throw
  }
}
function Own([string]$scope, [string]$job) {
  $pattern = 'UDCS-gang-' + $scope + '-*'
  if ($job) { $pattern = 'UDCS-gang-' + $scope + '-' + $job + '-*' }
  $found = @()
  foreach ($r in (Find $pattern 'PersistentStore')) {
    $m = ParseName ([string]$r.Name)
    if ($null -ne $m -and $m.Groups['scope'].Value -ceq $scope) { $found += ,$m }
  }
  return $found
}
function Wanted($m, $keep, $only) {
  $a = [int64]$m.Groups['att'].Value
  if ($null -ne $keep -and $a -eq [int64]$keep) { return $false }
  if ($null -ne $only -and $a -ne [int64]$only) { return $false }
  return $true
}
function Remove-Own([string]$scope, [string]$job, $keep, $only) {
  $removed = @()
  foreach ($m in (Own $scope $job)) {
    if (-not (Wanted $m $keep $only)) { continue }
    Remove-NetFirewallRule -Name $m.Value -PolicyStore PersistentStore
    $removed += $m.Value
  }
  foreach ($m in (Own $scope $job)) {
    if (Wanted $m $keep $only) { throw 'rules remain after removal' }
  }
  return $removed
}
function Read-Rule([string]$name) {
  $res = @()
  foreach ($r in (Find $name 'ActiveStore')) {
    $app = $r | Get-NetFirewallApplicationFilter
    $adr = $r | Get-NetFirewallAddressFilter
    $prt = $r | Get-NetFirewallPortFilter
    $res += ,[ordered]@{
      name = [string]$r.Name; direction = [string]$r.Direction; action = [string]$r.Action
      enabled = [string]$r.Enabled; profile = [string]$r.Profile; group = [string]$r.Group
      package = [string]$app.Package; protocol = [string]$prt.Protocol
      local_ports = @(Lst $prt.LocalPort); remote_ports = @(Lst $prt.RemotePort)
      local_addresses = @(Lst $adr.LocalAddress); remote_addresses = @(Lst $adr.RemoteAddress)
    }
  }
  return $res
}
function Op-Apply($req, [string]$scope, [string]$job, [int64]$att) {
  $sid = [string]$req.package_sid
  if ($sid -cnotmatch $SidRe) { throw 'bad sid' }
  $rules = @($req.rules)
  if ($rules.Count -lt 1 -or $rules.Count -gt 12) { throw 'bad rule count' }
  $order = @()
  foreach ($r in $rules) {
    $mm = ParseName ([string]$r.name)
    if ($null -eq $mm) { throw 'bad name' }
    $order += [string]$mm.Groups['role'].Value
  }
  if ($order.Count -ne $RoleSpec.Count -or @($order | Select-Object -Unique).Count -ne $RoleSpec.Count) { throw 'incomplete role set' }
  $seenAllow = $false
  foreach ($o in $order) {
    if (-not $RoleSpec.ContainsKey($o)) { throw 'unknown role' }
    if ($RoleSpec[$o][1] -ceq 'Allow') { $seenAllow = $true }
    elseif ($seenAllow) { throw 'allow before block' }
  }
  $made = @()
  try {
    foreach ($r in $rules) {
      $m = ParseName ([string]$r.name)
      if ($null -eq $m) { throw 'bad name' }
      if ($m.Groups['scope'].Value -cne $scope -or $m.Groups['job'].Value -cne $job -or [int64]$m.Groups['att'].Value -ne $att) { throw 'name mismatch' }
      if ([string]$r.package -cne $sid -or [string]$r.profile -cne 'Any' -or $r.enabled -ne $true -or [string]$r.group -cne $Group) { throw 'bad rule scope' }
      $spec = $RoleSpec[$m.Groups['role'].Value]
      if ($null -eq $spec) { throw 'unknown role' }
      $dir = $spec[0]; $act = $spec[1]; $pro = $spec[2]
      if ([string]$r.direction -cne $dir -or [string]$r.action -cne $act -or [string]$r.protocol -cne $pro) { throw 'role mismatch' }
      $p = @{
        Name = $m.Value; DisplayName = $m.Value; Group = $Group; Direction = $dir; Action = $act
        Package = $sid; Profile = 'Any'; Enabled = 'True'; Description = 'UDCS gang rank network confinement'
      }
      if ($pro -cne 'Any') { $p.Protocol = $pro }
      $ra = @(CheckList $r.remote_addresses $AddrRe 64)
      if ($ra.Count -lt 1) { throw 'remote addresses required' }
      if ($m.Groups['role'].Value -ceq 'in-allow' -or $m.Groups['role'].Value -ceq 'out-allow') {
        foreach ($a in $ra) {
          if ($a.Contains('-') -or $a.Contains('/')) { throw 'allow rules take single host addresses only' }
        }
      }
      $la = @(CheckList $r.local_addresses $AddrRe 8)
      $rp = @(CheckList $r.remote_ports $PortRe 16)
      $lp = @(CheckList $r.local_ports $PortRe 16)
      if ($ra.Count -gt 0) { $p.RemoteAddress = $ra }
      if ($la.Count -gt 0) { $p.LocalAddress = $la }
      if ($rp.Count -gt 0) { $p.RemotePort = $rp }
      if ($lp.Count -gt 0) { $p.LocalPort = $lp }
      if (@(Find $m.Value 'PersistentStore').Count -eq 0) {
        New-NetFirewallRule @p | Out-Null
        $made += $m.Value
      }
    }
    $actual = @()
    for ($i = 0; $i -lt 10; $i++) {
      $actual = @()
      foreach ($r in $rules) { $actual += (Read-Rule ([string]$r.name)) }
      if ($actual.Count -ge $rules.Count) { break }
      Start-Sleep -Milliseconds 300
    }
    return $actual
  }
  catch {
    foreach ($n in $made) { Remove-NetFirewallRule -Name $n -PolicyStore PersistentStore -ErrorAction SilentlyContinue }
    throw
  }
}
function Op-Read([string]$scope, [string]$job, [int64]$att) {
  $res = @()
  foreach ($r in (Find ('UDCS-gang-' + $scope + '-' + $job + '-' + $att + '-*') 'ActiveStore')) {
    $m = ParseName ([string]$r.Name)
    if ($null -eq $m -or $m.Groups['scope'].Value -cne $scope -or $m.Groups['job'].Value -cne $job -or [int64]$m.Groups['att'].Value -ne $att) { continue }
    $res += (Read-Rule $m.Value)
  }
  return $res
}
function Op-Status {
  $profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore | ForEach-Object {
    [ordered]@{ name = [string]$_.Name; enabled = [string]$_.Enabled; allow_local_rules = [string]$_.AllowLocalFirewallRules; default_inbound = [string]$_.DefaultInboundAction }
  })
  $cat = New-Object System.Collections.Hashtable
  foreach ($c in @(Get-NetConnectionProfile)) { $cat[[int]$c.InterfaceIndex] = [string]$c.NetworkCategory }
  $addrs = @()
  foreach ($a in @(Get-NetIPAddress | Where-Object { $_.AddressState -eq 'Preferred' } | Select-Object -First 64)) {
    $k = 'Unknown'
    if ($cat.ContainsKey([int]$a.InterfaceIndex)) { $k = $cat[[int]$a.InterfaceIndex] }
    $addrs += ,[ordered]@{ ip = [string]$a.IPAddress; category = $k; prefix = [int]$a.PrefixLength }
  }
  $dyn = $null
  $t = Get-NetTCPSetting | Where-Object { $_.DynamicPortRangeStartPort } | Select-Object -First 1
  if ($null -ne $t) { $dyn = [ordered]@{ start = [int]$t.DynamicPortRangeStartPort; count = [int]$t.DynamicPortRangeNumberOfPorts } }
  return [ordered]@{
    profiles = $profiles; service = [string](Get-Service -Name mpssvc).Status; addresses = $addrs
    dynamic_tcp = $dyn; language_mode = [string]$ExecutionContext.SessionState.LanguageMode
    ps_version = $PSVersionTable.PSVersion.ToString()
  }
}
$out = [ordered]@{ ok = $false }
try {
  $raw = $env:UDCS_FW_REQUEST
  if ([string]::IsNullOrEmpty($raw) -or $raw.Length -gt 32000) { throw 'no request' }
  $req = $raw | ConvertFrom-Json
  $op = [string]$req.op
  if ($op -ceq 'status') {
    $out['status'] = Op-Status
  } else {
    $scope = [string]$req.scope
    if ($scope -cnotmatch $ScopeRe) { throw 'bad scope' }
    $job = ''
    if ($null -ne $req.job_id) {
      $job = [string]$req.job_id
      if ($job -cnotmatch $JobRe) { throw 'bad job id' }
    }
    $keep = $null; $only = $null
    if ($null -ne $req.keep_attempt) { $keep = [int64]$req.keep_attempt }
    if ($null -ne $req.only_attempt) { $only = [int64]$req.only_attempt }
    if ($op -ceq 'apply') {
      if (-not $job -or $null -eq $req.attempt) { throw 'bad apply request' }
      $out['rules'] = @(Op-Apply $req $scope $job ([int64]$req.attempt))
    } elseif ($op -ceq 'read') {
      if (-not $job -or $null -eq $req.attempt) { throw 'bad read request' }
      $out['rules'] = @(Op-Read $scope $job ([int64]$req.attempt))
    } elseif ($op -ceq 'remove_job') {
      if (-not $job) { throw 'bad remove request' }
      $out['removed'] = @(Remove-Own $scope $job $keep $only)
    } elseif ($op -ceq 'sweep') {
      $out['removed'] = @(Remove-Own $scope '' $null $null)
    } else { throw 'unknown operation' }
  }
  $out['ok'] = $true
} catch {
  $msg = [string]$_.Exception.Message
  if ($msg.Length -gt 160) { $msg = $msg.Substring(0, 160) }
  $out['ok'] = $false
  $out['error'] = ($_.Exception.GetType().Name + ': ' + [regex]::Replace($msg, '[^\x20-\x7e]', '?'))
}
[Console]::Out.Write((ConvertTo-Json -InputObject $out -Compress -Depth 6))
"""

ENCODED_COMMAND = base64.b64encode(SCRIPT.encode("utf-16-le")).decode("ascii")


# -- the process runner -----------------------------------------------------------------------


@dataclass(frozen=True)
class RunnerResult:
    returncode: int | None  # None: killed after the timeout or the output cap
    stdout: bytes = b""
    timed_out: bool = False
    truncated: bool = False  # more than MAX_OUTPUT_BYTES of output


Runner = Callable[[list[str], dict[str, str], float], RunnerResult]


def system_directory() -> str:
    """The Windows System32 directory (GetSystemDirectoryW), never found through PATH."""
    if sys.platform != "win32":
        return r"C:\Windows\System32"
    import ctypes

    buffer = ctypes.create_unicode_buffer(260)
    length = ctypes.WinDLL("kernel32").GetSystemDirectoryW(buffer, 260)
    if not 0 < length < 260:
        raise GangNetworkError("cannot locate the Windows system directory")
    return buffer.value


def run_powershell(argv: list[str], env: dict[str, str], timeout: float) -> RunnerResult:
    """Run the child with a fixed argv and exactly `env`: no shell, no window, no stdin, a
    time limit (then killed) and an output cap (then killed)."""
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        process = subprocess.Popen(  # noqa: S603 -- argv is constant, env is the whitelist
            argv,
            env=env,
            shell=False,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            creationflags=flags,
        )
    except OSError as exc:
        raise GangNetworkError(f"cannot start PowerShell: {type(exc).__name__}") from exc
    buffer = bytearray()
    state = {"over": False}

    def pump() -> None:
        assert process.stdout is not None
        while True:
            chunk = process.stdout.read(4096)
            if not chunk:
                return
            if len(buffer) + len(chunk) > MAX_OUTPUT_BYTES:
                state["over"] = True
                process.kill()
                return
            buffer.extend(chunk)

    reader = threading.Thread(target=pump, name="udcs-fw-output", daemon=True)
    reader.start()
    reader.join(timeout)
    timed_out = reader.is_alive()
    if timed_out:
        process.kill()
    try:
        process.wait(10)
    except subprocess.TimeoutExpired:
        process.kill()
    reader.join(5)
    if process.stdout is not None:
        process.stdout.close()
    return RunnerResult(
        returncode=None if timed_out or state["over"] else process.returncode,
        stdout=bytes(buffer),
        timed_out=timed_out,
        truncated=state["over"],
    )


# -- the backend ------------------------------------------------------------------------------


class PowerShellFirewall:
    """The firewall backend: one PowerShell child per operation. `runner` is injectable so
    tests record the argv and environment and return scripted output."""

    def __init__(
        self,
        runner: Runner = run_powershell,
        *,
        system_dir: str | None = None,
        timeout: float = TIMEOUT_SECONDS,
    ) -> None:
        self._runner = runner
        self._system_dir = system_dir
        self._timeout = timeout

    def argv(self) -> list[str]:
        """Constant: it depends on nothing but the system directory."""
        sysdir = self._system_dir or system_directory()
        return [
            ntpath.join(sysdir, "WindowsPowerShell", "v1.0", "powershell.exe"),
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-EncodedCommand",
            ENCODED_COMMAND,
        ]

    def environment(self, request: str) -> dict[str, str]:
        sysdir = self._system_dir or system_directory()
        root = ntpath.dirname(sysdir)
        return {
            "SystemRoot": root,
            "windir": root,
            "TEMP": ntpath.join(root, "Temp"),
            "PSModulePath": ntpath.join(sysdir, "WindowsPowerShell", "v1.0", "Modules"),
            REQUEST_VARIABLE: request,
        }

    def _call(self, request: dict[str, Any], timeout: float | None = None) -> dict[str, Any]:
        body = json.dumps(request, separators=(",", ":"), ensure_ascii=True)
        if len(body) > MAX_REQUEST_CHARS:
            raise GangNetworkError("firewall request too large")
        limit = self._timeout if timeout is None else max(0.1, min(self._timeout, timeout))
        result = self._runner(self.argv(), self.environment(body), limit)
        if result.timed_out:
            raise GangNetworkError("PowerShell timed out and was killed")
        if result.truncated or len(result.stdout) > MAX_OUTPUT_BYTES:
            raise GangNetworkError("PowerShell output exceeded the size limit")
        if result.returncode != 0:
            raise GangNetworkError(f"PowerShell exited with code {result.returncode}")
        try:
            data = json.loads(result.stdout.decode("utf-8-sig"))
        except ValueError:
            raise GangNetworkError("PowerShell output is not valid JSON") from None
        if not isinstance(data, dict):
            raise GangNetworkError("PowerShell output is not a JSON object")
        if data.get("ok") is not True:
            raise GangNetworkError(f"firewall operation failed: {str(data.get('error'))[:200]}")
        return data

    @staticmethod
    def _request(op: str, **fields: Any) -> dict[str, Any]:
        base: dict[str, Any] = {
            "op": op,
            "scope": None,
            "job_id": None,
            "attempt": None,
            "keep_attempt": None,
            "only_attempt": None,
            "package_sid": None,
            "rules": [],
        }
        base.update(fields)
        return base

    def status(self) -> FirewallStatus:
        data = self._call(self._request("status"))
        status = data.get("status")
        if not isinstance(status, dict):
            raise GangNetworkError("status response is malformed")
        return FirewallStatus.from_wire(status)

    @staticmethod
    def _identify(rules: Sequence[Rule]) -> tuple[str, str, int, str]:
        """(scope, job, attempt, package) of a rule set that is one job, one attempt, one
        package, every rule on Profile Any, enabled and in the UDCS group."""
        if not rules:
            raise GangNetworkError("no rules to apply")
        scope = job_id = package = None
        attempt = 0
        for rule in rules:
            match = RULE_NAME_RE.match(rule.name)
            if match is None:
                raise GangNetworkError("invalid rule name")
            this = (match["scope"], match["job"], int(match["attempt"]))
            if scope is None:
                scope, job_id, attempt = this
                package = validate_package_sid(rule.package)
            elif this != (scope, job_id, attempt) or rule.package != package:
                raise GangNetworkError("rules of different jobs, attempts or packages")
            if rule.profile != "Any" or rule.enabled is not True or rule.group != RULE_GROUP:
                raise GangNetworkError("rule is not scoped to Profile Any, enabled, UDCS group")
        assert scope is not None and job_id is not None and package is not None
        validate_scope(scope)
        validate_job_id(job_id)
        validate_attempt(attempt)
        return scope, job_id, attempt, package

    def apply(
        self,
        rules: Sequence[Rule],
        *,
        protected: Callable[[str, int], bool] | None = None,
        timeout: float | None = None,
    ) -> None:
        """Create `rules` (one job, one attempt, one package; blocks first), then read them
        back from the ActiveStore and verify. On any failure this attempt's rules are
        removed (best effort) and GangNetworkError is raised, unless `protected(job,
        attempt)` says a registered rank still depends on them: those are never removed."""
        scope, job_id, attempt, package = self._identify(rules)
        try:
            data = self._call(
                self._request(
                    "apply",
                    scope=scope,
                    job_id=job_id,
                    attempt=attempt,
                    package_sid=package,
                    rules=[r.to_wire() for r in rules],
                ),
                timeout,
            )
            actual = data.get("rules")
            if not isinstance(actual, list):
                raise GangNetworkError("apply response is malformed")
            verify_readback(rules, [r for r in actual if isinstance(r, dict)])
        except GangNetworkError:
            if protected is not None and protected(job_id, attempt):
                logger.warning("a failed apply left the rules of a registered attempt alone")
                raise
            try:
                self.remove_job(scope, job_id, only_attempt=attempt)
            except GangNetworkError:
                logger.warning("could not remove the rules of a failed apply", exc_info=True)
            raise

    def verify(self, rules: Sequence[Rule]) -> None:
        """Re-read this attempt's rules from the ActiveStore and compare them with `rules`.
        ReadbackMismatch if they differ; GangNetworkError if they could not be read."""
        scope, job_id, attempt, _package = self._identify(rules)
        data = self._call(self._request("read", scope=scope, job_id=job_id, attempt=attempt))
        actual = data.get("rules")
        if not isinstance(actual, list):
            raise GangNetworkError("read response is malformed")
        verify_readback(rules, [r for r in actual if isinstance(r, dict)])

    def remove_job(
        self,
        scope: str,
        job_id: str,
        keep_attempt: int | None = None,
        *,
        only_attempt: int | None = None,
        timeout: float | None = None,
    ) -> list[str]:
        """Remove this scope's rules of `job_id` (all attempts; except `keep_attempt`; or
        only `only_attempt`). Returns the names removed."""
        data = self._call(
            self._request(
                "remove_job",
                scope=validate_scope(scope),
                job_id=validate_job_id(job_id),
                keep_attempt=None if keep_attempt is None else validate_attempt(keep_attempt),
                only_attempt=None if only_attempt is None else validate_attempt(only_attempt),
            ),
            timeout,
        )
        return _names(data)

    def sweep(self, scope: str) -> list[str]:
        """Remove every rule this agent scope created."""
        return _names(self._call(self._request("sweep", scope=validate_scope(scope))))


def _names(data: Mapping[str, Any]) -> list[str]:
    removed = data.get("removed", [])
    if not isinstance(removed, list):
        raise GangNetworkError("removal response is malformed")
    names = [str(n) for n in removed]
    if any(RULE_NAME_RE.match(n) is None for n in names):
        raise GangNetworkError("removal response names an unexpected rule")
    return names
