"""Per-job, peers-only network access for gang ranks (ADR 0005 section 3; M6c design in
docs/design/m6c-gang-network.md).

A package gang rank holds `privateNetworkClientServer` (a capability is fixed when its
process is created, so it can never be taken back) and is confined by package-scoped
Windows Firewall rules: every non-peer address is blocked both ways, and peers are
reachable over TCP on the allowed ports only. The rank's process is created only with a
`NetworkGrant`, and a grant exists only after the whole rule set was created and read back
from the ActiveStore. If anything fails there is no grant and no capability: the rank
fails as an infrastructure failure (never an unconfined fallback).

Lifecycle (one GangNetwork per agent, in memory only; no ledger file):
- `startup_sweep()` removes this agent's own leftover rules, then measures readiness.
- A dedicated worker thread (`start()`) does the slow firewall work that is not part of a
  rank's start: it refreshes readiness, re-verifies the rules of registered ranks (at least
  every two minutes, and at every readiness refresh) and removes the rules of released
  jobs. `ready()` and `grant()` only read memory, so the heartbeat and governor threads
  never wait for PowerShell.
- `prepare()` (sync thread, package ranks only) creates and verifies this attempt's rules,
  then removes the job's rules of other attempts, then registers the rank. It is
  synchronous but bounded: the PowerShell time it may use per sync is capped, and it fails
  closed beyond that.
- `grant()` (governor thread, under the manager lock; no firewall call) hands out the
  grant only for a registered rank of the same attempt.
- `release()` (every end path) unregisters at once and schedules removal.
- A rank whose rules no longer read back as intended (or whose node stopped being able to
  confine) is unregistered, reported by `take_revoked()` and terminated through the
  `terminate` callback; the node stops advertising gang networking.
- Shutdown makes no firewall calls: KILL_ON_JOB_CLOSE ends the processes, and leftover
  rules match no process until the next startup sweep or the uninstaller removes them.

GANG_NETWORK_ENABLED stays False until the M6c experiments (E4, E10, E12, E2/E5) have
passed on real hardware and the evidence is reviewed.
"""

from __future__ import annotations

import ipaddress
import logging
import threading
import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from udcs_agent.winplat.firewall import (
    ELIGIBLE_CATEGORIES,
    FirewallStatus,
    GangNetworkError,
    PowerShellFirewall,
    ReadbackMismatch,
    Rule,
    build_rule_set,
    check_peer_address,
    normalize_ip,
    validate_attempt,
    validate_job_id,
)
from udcs_shared.jobs import GangInfo

logger = logging.getLogger(__name__)

__all__ = [
    "DEFAULT_GANG_PORT_RANGE",
    "DEFAULT_PEER_NETWORKS",
    "GANG_CAPABILITIES",
    "GANG_NETWORK_ENABLED",
    "GangNetwork",
    "GangNetworkError",
    "NetworkGrant",
]

# A code constant, like USER_CODE_ENABLED: no config file can switch it on.
GANG_NETWORK_ENABLED = False
# Reviewed constant: a subset of {privateNetworkClientServer}. internetClient and
# internetClientServer are never granted without a new ADR decision.
GANG_CAPABILITIES: tuple[str, ...] = ("privateNetworkClientServer",)
# The private ranges: the upper bound of every peer policy (explicit or derived).
DEFAULT_PEER_NETWORKS: tuple[str, ...] = (
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "fc00::/7",
)
DEFAULT_GANG_PORT_RANGE = (29500, 29599)
READY_REFRESH_SECONDS = 600.0
READY_RETRY_SECONDS = 60.0
READY_MAX_AGE_SECONDS = 1200.0  # a stalled worker must not leave a stale "ready" behind
REVERIFY_SECONDS = 120.0  # registered ranks: rules and firewall state re-checked this often
UNVERIFIED_LIMIT = 2  # consecutive checks that could not read the state, then revoke
SYNC_BUDGET_SECONDS = 90.0  # PowerShell time prepare() may use per sync
CALL_TIMEOUT_SECONDS = 60.0  # one PowerShell call, further limited by the sync's budget left
MIN_DERIVED_PREFIX_V4 = 16  # a derived peer policy may not be wider than this (IPv4) ...
MIN_DERIVED_PREFIX_V6 = 64  # ... or this (IPv6); wider needs an explicit gang_peer_networks
_PRIVATE = tuple(ipaddress.ip_network(n) for n in DEFAULT_PEER_NETWORKS)


@dataclass(frozen=True)
class NetworkGrant:
    """Proof that this workload's rules exist and were verified. Required by
    launch_package to add GANG_CAPABILITIES."""

    workload_id: str
    attempt: int
    package_sid: str


@dataclass(eq=False)
class _Registration:
    workload_id: str
    job_id: str
    attempt: int
    package_sid: str
    rules: list[Rule]


def _local_addresses() -> set[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    import psutil

    out: set[ipaddress.IPv4Address | ipaddress.IPv6Address] = set()
    for items in psutil.net_if_addrs().values():
        for item in items:
            try:
                out.add(normalize_ip(item.address.split("%")[0]))
            except GangNetworkError:
                continue
    return out


def _is_private(network: ipaddress.IPv4Network | ipaddress.IPv6Network) -> bool:
    return any(network.version == p.version and network.subnet_of(p) for p in _PRIVATE)


class GangNetwork:
    def __init__(
        self,
        isolation: Any,
        backend: PowerShellFirewall,
        scope: str,
        peer_networks: Iterable[str] | None = None,
        *,
        port_range: tuple[int, int] = DEFAULT_GANG_PORT_RANGE,
        clock: Callable[[], float] = time.monotonic,
        local_addresses: Callable[[], Iterable[Any]] = _local_addresses,
        terminate: Callable[[str], None] | None = None,
        sync_budget_seconds: float = SYNC_BUDGET_SECONDS,
        reverify_seconds: float = REVERIFY_SECONDS,
    ) -> None:
        self._isolation = isolation
        self._backend = backend
        self._scope = scope
        # None: the policy is the subnets of this node's own Private/Domain interfaces.
        # An explicit list must consist of private ranges.
        self._explicit: list[ipaddress.IPv4Network | ipaddress.IPv6Network] | None = None
        if peer_networks is not None:
            try:
                nets = [ipaddress.ip_network(n, strict=True) for n in peer_networks]
            except (ValueError, TypeError):
                raise GangNetworkError("invalid peer network") from None
            if not nets or not all(_is_private(n) for n in nets):
                raise GangNetworkError("peer networks must be private ranges")
            self._explicit = nets
        self._port_range = port_range
        self._clock = clock
        self._local = local_addresses
        self._terminate = terminate
        self._budget = sync_budget_seconds
        self._reverify_every = reverify_seconds
        self._lock = threading.RLock()  # memory only: never held across a firewall call
        self._fw_lock = threading.Lock()  # one PowerShell operation at a time
        self._registered: dict[str, _Registration] = {}  # workload id -> registration
        self._granted: set[tuple[str, int]] = set()  # (job, attempt) grant() handed out
        self._workload_of: dict[str, str] = {}  # job id -> workload id
        self._touched: set[str] = set()  # jobs that may have rules
        self._pending: set[str] = set()  # jobs whose rules are to be removed
        self._revoked: dict[str, str] = {}  # job id -> reason, until taken
        self._status: FirewallStatus | None = None
        self._ready = False
        self._checked_at: float | None = None
        self._verified_at: float | None = None
        self._unverified = 0
        self._swept = False
        self._process: dict[str, bool] | None = None  # latest snapshot: workload -> process?
        self._held: set[str] = set()
        self._spent = 0.0  # PowerShell seconds used by prepare() since the last sync began
        self._stop = threading.Event()
        self._wake = threading.Event()
        self._thread: threading.Thread | None = None

    # -- the worker thread -------------------------------------------------------------------

    def start(self) -> None:
        """Start the worker that keeps readiness fresh, re-verifies registered ranks and
        removes released jobs' rules. Idempotent."""
        if not self._enabled() or (self._thread is not None and self._thread.is_alive()):
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="udcs-gang-firewall", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        """Ask the worker to end. No firewall call is made; a PowerShell child already
        running is not waited for (it is bounded by its own timeout)."""
        self._stop.set()
        self._wake.set()
        thread = self._thread
        if thread is not None:
            thread.join(0.5)

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                self.work_once()
            except Exception:  # the worker must not die: the next cycle retries
                logger.exception("gang firewall worker failed")
            self._wake.wait(timeout=5.0)
            self._wake.clear()

    def work_once(self) -> None:
        """One worker cycle: readiness / re-verification when due, then pending removals."""
        if not self._enabled():
            return
        now = self._clock()
        with self._lock:
            registered = bool(self._registered)
            checked = self._checked_at
            verified = self._verified_at
            ready = self._ready
        if registered:
            due = verified is None or now - verified >= self._reverify_every
        elif checked is None:
            due = False  # never measured: startup_sweep does that
        else:
            due = now - checked >= (READY_REFRESH_SECONDS if ready else READY_RETRY_SECONDS)
        if due:
            self.refresh()
        self._remove_pending()

    # -- readiness ---------------------------------------------------------------------------

    @staticmethod
    def _enabled() -> bool:
        return GANG_NETWORK_ENABLED

    def startup_sweep(self) -> None:
        """Remove this agent's leftover rules, then measure readiness. Never raises."""
        if not self._enabled():
            return
        with self._fw_lock:
            self._sweep()
            self._check_locked()

    def _sweep(self) -> None:
        try:
            removed = self._backend.sweep(self._scope)
            self._swept = True
            if removed:
                logger.info("removed %d leftover gang firewall rules", len(removed))
        except GangNetworkError as exc:
            self._swept = False
            logger.warning("gang firewall sweep failed: %s", exc)

    def ready(self) -> bool:
        """Can this node confine a gang right now? The cached answer of the last check: no
        PowerShell, safe on any thread. False once the answer is older than 20 minutes."""
        if not self._enabled():
            return False
        with self._lock:
            if not self._ready or self._checked_at is None:
                return False
            return self._clock() - self._checked_at <= READY_MAX_AGE_SECONDS

    def refresh(self) -> bool:
        """Measure readiness now (runs PowerShell) and re-verify registered ranks. Called
        by the worker, at start-up and when a prepare finds a stale status."""
        if not self._enabled():
            return False
        with self._fw_lock:
            return self._check_locked()

    def _check_locked(self) -> bool:
        """Measure the node and re-read the registered ranks' rules. `_fw_lock` is held."""
        now = self._clock()
        status: FirewallStatus | None = None
        problems: list[str] = []
        unreadable = False
        try:
            if not self._swept:
                self._sweep()
            status = self._backend.status()
            problems = status.problems() if self._swept else ["leftover rules not swept"]
            problems += self._policy_problems(status)
        except GangNetworkError as exc:
            unreadable = True
            logger.warning("gang networking readiness check failed: %s", exc)
        ready = status is not None and not problems
        if problems:
            logger.warning("gang networking not offered: %s", "; ".join(problems))
        with self._lock:
            self._status = status if status is not None else self._status
            self._ready, self._checked_at = ready, now
            ranks = list(self._registered.values())
        if ranks:
            self._verify_ranks(ranks, problems, unreadable)
        return self.ready()

    def _verify_ranks(self, ranks: list[_Registration], problems: list[str], unreadable: bool):
        """Revoke the ranks whose confinement cannot be confirmed. A rule mismatch or a
        node that cannot confine is definitive; one unreadable check is tolerated once."""
        if problems:
            self._revoke(ranks, "the node can no longer confine a gang: " + "; ".join(problems))
            return
        mismatched: list[_Registration] = []
        failed = unreadable
        if not unreadable:
            for rank in ranks:
                try:
                    self._backend.verify(rank.rules)
                except ReadbackMismatch as exc:
                    mismatched.append(rank)
                    logger.error("gang rules of job %s no longer match: %s", rank.job_id, exc)
                except GangNetworkError as exc:
                    failed = True
                    logger.warning("gang rules could not be re-read: %s", exc)
        if mismatched:
            self._revoke(mismatched, "the firewall rules no longer match what was verified")
        if failed:
            self._unverified += 1
            if self._unverified >= UNVERIFIED_LIMIT:
                self._revoke(ranks, "the firewall rules could not be re-verified")
        else:
            self._unverified = 0
            with self._lock:
                self._verified_at = self._clock()

    def _revoke(self, ranks: list[_Registration], reason: str) -> None:
        """Unregister `ranks` (no new grant), stop advertising, remember why and ask the
        manager to end them. A newer registration of the same workload is left alone."""
        gone: list[_Registration] = []
        with self._lock:
            for rank in ranks:
                if self._registered.get(rank.workload_id) is rank:
                    del self._registered[rank.workload_id]
                    self._revoked[rank.job_id] = reason
                    self._pending.add(rank.job_id)
                    gone.append(rank)
            if gone:
                self._ready = False
        for rank in gone:
            logger.error("gang rank %s revoked: %s", rank.job_id, reason)
            if self._terminate is not None:
                try:
                    self._terminate(rank.workload_id)
                except Exception:
                    logger.exception("could not ask the manager to end %s", rank.workload_id)

    def take_revoked(self) -> dict[str, str]:
        """Job id -> reason of the ranks revoked since the last call (JobSync fails them as
        infrastructure failures)."""
        with self._lock:
            out, self._revoked = self._revoked, {}
        return out

    def _policy_networks(
        self, status: FirewallStatus
    ) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
        if self._explicit is not None:
            return self._explicit
        return [net for net, too_wide in self._derived(status) if not too_wide]

    @staticmethod
    def _derived(
        status: FirewallStatus,
    ) -> list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, bool]]:
        """(network, too wide to derive) of each eligible interface's private subnet."""
        out: list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, bool]] = []
        for item in status.addresses:
            if item.category not in ELIGIBLE_CATEGORIES or item.prefix is None:
                continue
            try:
                net = ipaddress.ip_network(f"{normalize_ip(item.ip)}/{item.prefix}", strict=False)
            except (ValueError, GangNetworkError):
                continue
            if _is_private(net):
                floor = MIN_DERIVED_PREFIX_V4 if net.version == 4 else MIN_DERIVED_PREFIX_V6
                out.append((net, net.prefixlen < floor))
        return out

    def _in_policy(self, address: Any, status: FirewallStatus) -> bool:
        return any(
            address in net
            for net in self._policy_networks(status)
            if net.version == address.version
        )

    def _policy_problems(self, status: FirewallStatus) -> list[str]:
        if self._explicit is None:
            # Only Private/Domain subnets can be peers at all, and only narrow ones: a /8 on
            # the NIC must not make 16 million addresses peers.
            wide = [str(net) for net, too_wide in self._derived(status) if too_wide]
            if wide:
                return [
                    f"derived peer network {wide[0]} is wider than /{MIN_DERIVED_PREFIX_V4} "
                    f"(/{MIN_DERIVED_PREFIX_V6} for IPv6): set gang_peer_networks explicitly"
                ]
            return []
        for item in status.addresses:
            try:
                address = normalize_ip(item.ip)
            except GangNetworkError:
                continue
            if self._in_policy(address, status) and item.category == "Public":
                return ["a gang-eligible interface is on a Public network"]
        return []

    # -- prepare -----------------------------------------------------------------------------

    def _validated_peers(self, gang: GangInfo, status: FirewallStatus) -> tuple[Any, list[Any]]:
        peers = [normalize_ip(p) for p in gang.peers]
        if len(peers) != gang.world_size or len(set(peers)) != len(peers):
            raise GangNetworkError("peer list does not match the world size or has duplicates")
        for address in peers:
            check_peer_address(address)
            if not self._in_policy(address, status):
                raise GangNetworkError("a peer is outside the allowed peer networks")
        if gang.rank >= len(peers):
            raise GangNetworkError("rank outside the peer list")
        own = peers[gang.rank]
        if own not in {normalize_ip(a) for a in self._local()}:
            raise GangNetworkError("this rank's address is not a local address")
        return own, peers

    def _allowed_ports(self, status: FirewallStatus) -> list[tuple[int, int]]:
        if status.dynamic_tcp is None:
            raise GangNetworkError("dynamic port range unknown")
        return [self._port_range, status.dynamic_tcp]

    def _attempt_registered(self, job_id: str, attempt: int) -> bool:
        """Do a registered rank or an already handed-out grant depend on these rules?"""
        with self._lock:
            return (job_id, attempt) in self._granted or any(
                r.job_id == job_id and r.attempt == attempt for r in self._registered.values()
            )

    def _unregister_workload(self, workload_id: str) -> None:
        """Drop the workload's registration (so grant() answers None) before any firewall
        call of a new prepare: rules of a registered attempt must never be touched while a
        grant for them can still be handed out."""
        with self._lock:
            old = self._registered.pop(workload_id, None)
            if old is not None:
                self._pending.add(old.job_id)

    def _spend(self, started: float) -> None:
        self._spent += max(0.0, self._clock() - started)

    def _check_budget(self) -> None:
        if self._spent >= self._budget:
            raise GangNetworkError("gang network preparation exceeded its time budget")

    def prepare(self, job_id: str, gang: GangInfo, workload_id: str) -> None:
        """Create and verify this attempt's rules and register the rank. Idempotent.
        Raises GangNetworkError; the caller then fails the rank (no grant exists)."""
        if not self._enabled():
            raise GangNetworkError("gang networking is disabled")
        job = validate_job_id(job_id)
        attempt = validate_attempt(gang.gang_attempt)
        with self._lock:
            current = self._registered.get(workload_id)
            same = (
                current
                if (current and (current.job_id, current.attempt) == (job, attempt))
                else None
            )
        if same is not None:
            self._verify_registered(same)  # never remove or re-apply the rules it runs under
            return
        self._unregister_workload(workload_id)  # before anything else, firewall or not
        if not self.ready():
            raise GangNetworkError("gang networking is not ready on this node")
        started = self._clock()
        if not self._fw_lock.acquire(timeout=max(0.1, self._budget - self._spent)):
            self._spend(started)
            raise GangNetworkError("the firewall is busy; try again at the next sync")
        try:
            self._spend(started)
            self._prepare_locked(job, attempt, gang, workload_id)
        finally:
            self._fw_lock.release()

    def _verify_registered(self, rank: _Registration) -> None:
        """Prepare of an attempt that is already registered: re-read its rules only. A rank
        whose rules cannot be confirmed is unregistered (no new grant) and the call fails."""
        started = self._clock()
        if not self._fw_lock.acquire(timeout=max(0.1, self._budget - self._spent)):
            self._spend(started)
            raise GangNetworkError("the firewall is busy; try again at the next sync")
        try:
            self._spend(started)
            self._check_budget()
            started = self._clock()
            try:
                self._backend.verify(rank.rules)
            finally:
                self._spend(started)
        except GangNetworkError:
            with self._lock:
                if self._registered.get(rank.workload_id) is rank:
                    del self._registered[rank.workload_id]
                    self._pending.add(rank.job_id)
                    self._ready = False
            raise
        finally:
            self._fw_lock.release()

    def _call_timeout(self) -> float:
        """The runner timeout for the next call: what is left of this sync's budget."""
        return max(1.0, min(CALL_TIMEOUT_SECONDS, self._budget - self._spent))

    def _prepare_locked(self, job: str, attempt: int, gang: GangInfo, workload_id: str) -> None:
        status = self._status
        if status is None:
            raise GangNetworkError("gang networking is not ready on this node")
        refreshed = False
        while True:
            try:
                own, peers = self._validated_peers(gang, status)
                category = status.category_of(str(own))
            except GangNetworkError:
                if refreshed:
                    raise
                category = None
            if category is not None:
                break
            if refreshed:
                break
            self._check_budget()
            started = self._clock()
            try:
                self._check_locked()
            finally:
                self._spend(started)
            refreshed = True
            status = self._status
            if not self.ready() or status is None:
                raise GangNetworkError("gang networking is not ready on this node")
        if category not in ELIGIBLE_CATEGORIES:
            raise GangNetworkError("this rank's interface is unknown or not a Private network")
        ports = self._allowed_ports(status)
        for port in (gang.my_port, gang.master_port):
            if not any(low <= port <= high for low, high in ports):
                raise GangNetworkError("a gang port is outside the allowed ports")
        try:
            sid = self._isolation.package_sid(workload_id)
        except OSError as exc:
            raise GangNetworkError(f"cannot derive the package SID: {exc}") from exc
        rules = build_rule_set(self._scope, job, attempt, sid, own, peers, ports)
        with self._lock:
            self._touched.add(job)
            self._workload_of[job] = workload_id
        try:
            self._check_budget()
            started = self._clock()
            try:
                self._backend.apply(
                    rules, protected=self._attempt_registered, timeout=self._call_timeout()
                )
            finally:
                self._spend(started)
            self._check_budget()
            started = self._clock()
            try:
                self._backend.remove_job(self._scope, job, attempt, timeout=self._call_timeout())
            finally:
                self._spend(started)
        except Exception as exc:  # fail closed; the caller fails the rank
            with self._lock:
                self._pending.add(job)
            if isinstance(exc, GangNetworkError):
                raise
            raise GangNetworkError(f"firewall backend failed: {type(exc).__name__}") from exc
        with self._lock:
            self._pending.discard(job)
            self._registered[workload_id] = _Registration(workload_id, job, attempt, sid, rules)
            self._verified_at = self._clock()

    # -- grant and release -------------------------------------------------------------------

    def grant(self, workload_id: str, attempt: int) -> NetworkGrant | None:
        """Thread-safe, no firewall call. None unless this workload is registered for
        exactly this attempt."""
        if not self._enabled():
            return None
        with self._lock:
            entry = self._registered.get(workload_id)
            if entry is None or entry.attempt != attempt:
                return None
            self._granted.add((entry.job_id, entry.attempt))
            return NetworkGrant(workload_id, entry.attempt, entry.package_sid)

    def release(self, job_id: str) -> None:
        """Unregister now (no new grant) and schedule removal. Idempotent; never raises."""
        with self._lock:
            for wid in [w for w, r in self._registered.items() if r.job_id == job_id]:
                del self._registered[wid]
            self._granted = {g for g in self._granted if g[0] != job_id}
            if job_id in self._touched:
                self._pending.add(job_id)

    # -- pending removal ---------------------------------------------------------------------

    def process_pending(self, snapshot: Mapping[str, Mapping[str, Any]], held: set[str]) -> None:
        """Called once per sync, on the sync thread: record the latest manager snapshot and
        the assigned jobs for the worker, start a new sync's PowerShell budget and wake the
        worker. Makes no firewall call."""
        process = {wid: bool(item.get("has_process", True)) for wid, item in snapshot.items()}
        with self._lock:
            self._process, self._held = process, set(held)
            self._spent = 0.0
        self._wake.set()

    def _remove_pending(self) -> None:
        """Remove a released job's rules only when the job is no longer assigned and the
        latest snapshot shows no process of its workload. A failure is retried."""
        with self._lock:
            if self._process is None:
                return
            todo = [j for j in self._pending if j not in self._held]
        for job in todo:
            with self._fw_lock:
                with self._lock:
                    if job not in self._pending or job in self._registered_jobs():
                        continue
                    wid = self._workload_of.get(job)
                    process = self._process or {}
                    if job in self._held or (wid is not None and process.get(wid, False)):
                        continue
                try:
                    self._backend.remove_job(self._scope, job)
                except GangNetworkError as exc:
                    logger.warning("gang firewall removal failed (will retry): %s", exc)
                    continue
                with self._lock:
                    self._pending.discard(job)
                    self._touched.discard(job)
                    self._workload_of.pop(job, None)

    def _registered_jobs(self) -> set[str]:
        return {r.job_id for r in self._registered.values()}
