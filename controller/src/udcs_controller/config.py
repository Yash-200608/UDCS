"""Controller configuration, read from `UDCS_*` environment variables.

There are deliberately no defaults for deployment-specific values (database
URL): a controller that silently starts against the wrong database is worse
than one that refuses to start.
"""

from __future__ import annotations

import ipaddress
import json
import logging
from datetime import timedelta
from functools import lru_cache
from typing import Annotated, Any

from pydantic import Field, IPvAnyNetwork, field_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

from udcs_shared.agent_api import MAX_HEARTBEAT_SECONDS, MIN_HEARTBEAT_SECONDS
from udcs_shared.packages import PackagePolicy

_TRUSTED_PROXIES_HELP = (
    "UDCS_TRUSTED_PROXIES must be a JSON list or a comma-separated list of IP addresses "
    "or networks, e.g. 10.0.0.5,10.0.1.0/24"
)
_IPV4_MAPPED = ipaddress.IPv6Network("::ffff:0:0/96")
# Trusted-proxy networks: wider than the first is refused at startup, wider than the
# second is accepted with a warning. A BFF is one or a few hosts; a /8 is 16M addresses.
_PROXY_PREFIX_REFUSE = {4: 8, 6: 32}
_PROXY_PREFIX_WARN = {4: 24, 6: 64}

logger = logging.getLogger(__name__)
DEFAULT_SUMMARY_MIN_NODES = 5


def _trusted_network(entry: object) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    """One trusted-proxy entry, strictly: a bare IP is a /32 or /128 network."""
    if isinstance(entry, ipaddress.IPv4Network | ipaddress.IPv6Network):
        network = entry
    elif isinstance(entry, str):
        text = entry.strip()
        try:
            network = ipaddress.ip_network(text)  # strict: host bits set is an error
        except ValueError as exc:
            message = f"{_TRUSTED_PROXIES_HELP}; entry {entry!r} is invalid: {exc}"
            raise ValueError(message) from None
    else:
        raise ValueError(f"{_TRUSTED_PROXIES_HELP}; entry {entry!r} is not a string")
    if network.prefixlen == 0:
        raise ValueError(
            f"{_TRUSTED_PROXIES_HELP}; entry {entry!r} trusts every address, which would let "
            "any client choose its own X-Forwarded-For"
        )
    widest = _PROXY_PREFIX_REFUSE[network.version]
    if network.prefixlen < widest:
        raise ValueError(
            f"{_TRUSTED_PROXIES_HELP}; entry {entry!r} is wider than /{widest}: every host in "
            "it could choose the client address the controller records. List the BFF hosts "
            "or the smallest network that holds them"
        )
    if isinstance(network, ipaddress.IPv6Network):
        if network.network_address.scope_id is not None:
            raise ValueError(f"{_TRUSTED_PROXIES_HELP}; entry {entry!r} has a zone id")
        if network.subnet_of(_IPV4_MAPPED):
            raise ValueError(
                f"{_TRUSTED_PROXIES_HELP}; entry {entry!r} is IPv4-mapped: write the IPv4 "
                "form (peers are compared as IPv4)"
            )
    return network


def log_trusted_proxies(networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network]) -> None:
    """Startup record of what X-Forwarded-For trust is in force, and a warning for each
    network wide enough to be a likely mistake (still accepted; see _PROXY_PREFIX_WARN)."""
    if not networks:
        logger.info("trusted proxies: none (X-Forwarded-For is ignored)")
        return
    logger.info("trusted proxies: %s", ", ".join(str(network) for network in networks))
    for network in networks:
        limit = _PROXY_PREFIX_WARN[network.version]
        if network.prefixlen < limit:
            logger.warning(
                "trusted proxy network %s is wider than /%d: any host in it can choose the "
                "client address used for rate limits and audit records",
                network,
                limit,
            )


@lru_cache(maxsize=8)
def _parse_policy(raw: str) -> PackagePolicy:
    return PackagePolicy.model_validate_json(raw)


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="UDCS_", extra="ignore")

    database_url: str = Field(
        repr=False,
        description="SQLAlchemy URL, e.g. postgresql+psycopg://udcs@db-host/udcs",
    )
    heartbeat_interval_seconds: int = Field(
        default=15, ge=MIN_HEARTBEAT_SECONDS, le=MAX_HEARTBEAT_SECONDS
    )
    offline_after_missed_heartbeats: int = Field(default=3, ge=2, le=20)
    session_ttl_minutes: int = Field(default=12 * 60, ge=5, le=7 * 24 * 60)
    enrollment_key_max_ttl_minutes: int = Field(default=14 * 24 * 60, ge=5, le=90 * 24 * 60)
    enrollment_key_max_uses: int = Field(default=500, ge=1, le=100_000)
    node_credential_max_age_days: int = Field(default=30, ge=1, le=365)
    protection_policy_version: int = Field(default=1, ge=1)
    login_attempts_per_minute: int = Field(default=10, ge=1, le=10_000)
    # Failed sign-ins from one address, all usernames together. Well above the web apps' own
    # 30 per browser, so one browser cannot lock everyone out behind an untrusted web app.
    login_attempts_per_ip_per_minute: int = Field(default=100, ge=1, le=10_000)
    enroll_attempts_per_minute: int = Field(default=10, ge=1, le=10_000)
    # Slow and numerous clients (core/body_limits.py, core/connections.py).
    # A request body: the longest silence, and the slowest average rate, that are accepted.
    body_idle_timeout_seconds: float = Field(default=30, gt=0, le=600)
    body_min_bytes_per_second: int = Field(default=16 * 1024, ge=1)
    # What all requests together may hold of bodies beyond their first 64 KiB.
    body_buffer_bytes: int = Field(default=256 * 2**20, ge=1)
    # A connection that has not sent complete request headers within this time is closed.
    header_timeout_seconds: float = Field(default=10, gt=0, le=300)
    max_connections: int = Field(default=1000, ge=2, le=100_000)
    # From one address. Loopback and UDCS_TRUSTED_PROXIES (the web apps) are exempt.
    max_connections_per_address: int = Field(default=64, ge=1, le=100_000)
    # Jobs (catalog workloads). A lease not renewed for this long is requeued.
    job_lease_seconds: int = Field(default=120, ge=30, le=3600)
    job_max_failures: int = Field(default=3, ge=1, le=20)
    job_max_requeues: int = Field(default=10, ge=1, le=100)
    max_active_jobs_per_user: int = Field(default=50, ge=1, le=100_000)
    # Task arrays (ADR 0005): queued tasks one owner may have across all their groups.
    # Plain jobs keep their own allowance above; group tasks do not count against it.
    max_queued_tasks_per_user: int = Field(default=5000, ge=1, le=1_000_000)
    job_log_lines_max: int = Field(default=500, ge=50, le=100_000)
    # Gangs (ADR 0005 section 2, M6b). A node's offer for a gang rank lives this long
    # (about two syncs at the default heartbeat); a gang forms only from fresh offers.
    gang_offer_seconds: int = Field(default=30, ge=5, le=600)
    # A formed gang whose ranks are not all reported by their nodes within this time is
    # released back to the queue (not a failure).
    gang_formation_timeout_seconds: int = Field(default=60, ge=10, le=3600)
    # Whole-gang requeues (a rank failed for an infrastructure reason, was evicted, lost
    # its lease or its node) before the group is failed.
    gang_max_requeues: int = Field(default=5, ge=0, le=100)
    # Formation-timeout releases (a rank never collected by its node) before the group is
    # failed, so a gang cannot cycle between formation and release forever.
    gang_max_releases: int = Field(default=10, ge=1, le=1000)
    # Queued gangs one owner may have: a gang that cannot form holds offers and slots.
    max_queued_gangs_per_user: int = Field(default=4, ge=1, le=32)
    # Ports handed to ranks, unique per node among its active gangs ("low-high").
    gang_port_range: str = Field(default="29500-29599", pattern=r"^[0-9]{4,5}-[0-9]{4,5}$")
    # TEST/DEMO ONLY: accept catalog-workload gangs, so formation, delivery and abort can
    # be exercised without user code. Real gangs are package jobs (DDP).
    gang_allow_catalog: bool = False
    # Operator procedure (ADR 0003): a grant needs a passing exposure audit of the node's
    # current OS image that is at most this old.
    exposure_audit_max_age_days: int = Field(default=90, ge=1, le=3650)
    # User code (ADR 0001/0002). OFF until every ADR gate has passed; packaging, storage and
    # staging work regardless, but no package job is accepted while this is false.
    user_code_enabled: bool = False
    blob_dir: str = Field(default="var/blobs", description="content-addressed store root")
    # First-admin setup (server MSI). The installer writes the SHA-256 of a one-time code to
    # this file; while it exists and no user exists, loopback peers may create the first
    # admin. Both files are deleted once the admin exists.
    setup_hash_file: str | None = None
    setup_code_file: str | None = None
    package_policy_json: str = Field(
        default="{}", description="PackagePolicy overrides as JSON (limits are policy-driven)"
    )
    # Peers whose X-Forwarded-For is believed (the portal/console BFF hosts). Empty: the
    # header is ignored and the client IP is the TCP peer, exactly as before W1.
    # Env: a JSON list or a comma-separated string; a bare IP means /32 or /128.
    trusted_proxies: Annotated[list[IPvAnyNetwork], NoDecode] = Field(default_factory=list)
    # G1: pool utilization in GET /resources/summary is shown only when at least this many
    # nodes report usage (and its GPU block only when this many nodes report a GPU).
    # Below it every value is null. 2 is the floor: with k=1 a value is one node's value.
    summary_min_nodes: int = Field(default=DEFAULT_SUMMARY_MIN_NODES, ge=2, le=1000)
    log_level: str = Field(default="INFO", pattern=r"^(DEBUG|INFO|WARNING|ERROR)$")
    log_json: bool = True

    @field_validator("trusted_proxies", mode="before")
    @classmethod
    def _parse_trusted_proxies(cls, value: Any) -> list[Any]:
        if isinstance(value, str):
            text = value.strip()
            if not text:
                return []
            if text.startswith("["):
                try:
                    value = json.loads(text)
                except json.JSONDecodeError as exc:
                    raise ValueError(f"{_TRUSTED_PROXIES_HELP}; invalid JSON: {exc}") from None
            else:
                value = text.split(",")
        if not isinstance(value, list | tuple):
            raise ValueError(f"{_TRUSTED_PROXIES_HELP}; got {type(value).__name__}")
        return [_trusted_network(entry) for entry in value]

    @field_validator("gang_port_range")
    @classmethod
    def _check_gang_ports(cls, value: str) -> str:
        low, high = (int(part) for part in value.split("-"))
        if not 1024 <= low <= high <= 65535:
            raise ValueError("UDCS_GANG_PORT_RANGE must be low-high within 1024-65535")
        return value

    @property
    def gang_ports(self) -> range:
        low, high = (int(part) for part in self.gang_port_range.split("-"))
        return range(low, high + 1)

    @property
    def gang_offer_ttl(self) -> timedelta:
        return timedelta(seconds=self.gang_offer_seconds)

    @property
    def gang_formation_timeout(self) -> timedelta:
        return timedelta(seconds=self.gang_formation_timeout_seconds)

    @property
    def offline_after(self) -> timedelta:
        return timedelta(
            seconds=self.heartbeat_interval_seconds * self.offline_after_missed_heartbeats
        )

    @property
    def package_policy(self) -> PackagePolicy:  # read on every request; parsed once
        return _parse_policy(self.package_policy_json or "{}")

    @property
    def job_lease(self) -> timedelta:
        return timedelta(seconds=self.job_lease_seconds)

    @property
    def session_ttl(self) -> timedelta:
        return timedelta(minutes=self.session_ttl_minutes)
