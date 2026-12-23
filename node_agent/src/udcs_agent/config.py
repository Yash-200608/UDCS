"""Agent configuration (`agent.toml` in the data directory)."""

from __future__ import annotations

import ipaddress
import json
import os
import sys
import tomllib
from dataclasses import dataclass
from pathlib import Path

from udcs_shared.urls import url_problem

# The private ranges (same as udcs_agent.gang_network.DEFAULT_PEER_NETWORKS; kept literal: this
# module imports nothing of it). An explicit gang_peer_networks list must lie inside them. With
# no list, the agent derives the peer networks from the node's own Private/Domain subnets.
PRIVATE_GANG_NETWORKS = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")
DEFAULT_GANG_PORT_RANGE = "29500-29599"
_PRIVATE = tuple(ipaddress.ip_network(n) for n in PRIVATE_GANG_NETWORKS)

CONFIG_FILENAME = "agent.toml"
CREDENTIAL_FILENAME = "node-credential.bin"


def default_data_dir() -> Path:
    if sys.platform == "win32":
        return Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData")) / "UDCS" / "agent"
    return Path("/var/lib/udcs-agent")


class ConfigError(Exception):
    pass


def validate_controller_url(url: str, *, allow_insecure_http: bool) -> str:
    problem = url_problem(url, allow_insecure_http=allow_insecure_http)
    if problem:
        raise ConfigError(problem)
    return url.rstrip("/")


def _validated_networks(values: object) -> tuple[str, ...] | None:
    """None (no list: derive from the node's interfaces) or private CIDR networks. Anything
    else, including a value that is not a list, raises ConfigError."""
    if values is None:
        return None
    if not isinstance(values, list | tuple) or not values:
        raise ConfigError("gang_peer_networks must be a non-empty list of CIDR networks")
    out: list[str] = []
    for value in values:
        try:
            net = ipaddress.ip_network(str(value), strict=True)
        except ValueError:
            raise ConfigError(f"gang_peer_networks: {str(value)[:60]!r} is not a CIDR") from None
        if not any(net.version == p.version and net.subnet_of(p) for p in _PRIVATE):
            raise ConfigError(f"gang_peer_networks: {net} is not a private range")
        out.append(str(net))
    return tuple(out)


def _validated_ports(value: object) -> str:
    if not isinstance(value, str):
        raise ConfigError("gang_port_range must look like 29500-29599")
    try:
        low, high = (int(p) for p in value.split("-"))
    except ValueError:
        raise ConfigError("gang_port_range must look like 29500-29599") from None
    if not 1024 <= low <= high <= 65535:
        raise ConfigError("gang_port_range must be within 1024-65535")
    return f"{low}-{high}"


@dataclass(frozen=True)
class AgentConfig:
    controller_url: str
    ca_bundle: Path | None = None
    allow_insecure_http: bool = False
    request_timeout_seconds: float = 10.0
    node_name: str | None = None
    # M6c: addresses a gang's peers may have (CIDRs), and the controller's gang port range.
    # None: the subnets of this node's own Private/Domain interfaces.
    gang_peer_networks: tuple[str, ...] | None = None
    gang_port_range: str = DEFAULT_GANG_PORT_RANGE
    # Set (and the two fields above reset) when the gang settings are malformed: the agent
    # still starts, but offers no gang networking. Never a fallback to other values.
    gang_config_error: str | None = None

    def __post_init__(self) -> None:
        try:
            networks = _validated_networks(self.gang_peer_networks)
            ports = _validated_ports(self.gang_port_range)
        except ConfigError as exc:
            networks, ports = None, DEFAULT_GANG_PORT_RANGE
            object.__setattr__(self, "gang_config_error", str(exc))
        object.__setattr__(self, "gang_peer_networks", networks)
        object.__setattr__(self, "gang_port_range", ports)
        object.__setattr__(
            self,
            "controller_url",
            validate_controller_url(
                self.controller_url, allow_insecure_http=self.allow_insecure_http
            ),
        )
        if self.ca_bundle is not None and not Path(self.ca_bundle).is_file():
            raise ConfigError(f"CA bundle not found: {self.ca_bundle}")
        if not 1 <= self.request_timeout_seconds <= 120:
            raise ConfigError("request_timeout_seconds must be between 1 and 120")


def load_config(data_dir: Path) -> AgentConfig:
    path = data_dir / CONFIG_FILENAME
    try:
        raw = tomllib.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise ConfigError(f"{path} not found; run `udcs-agent enroll` first") from None
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"{path} is not valid TOML: {exc}") from None
    try:
        return AgentConfig(
            controller_url=raw["controller_url"],
            ca_bundle=Path(raw["ca_bundle"]) if raw.get("ca_bundle") else None,
            allow_insecure_http=bool(raw.get("allow_insecure_http", False)),
            request_timeout_seconds=float(raw.get("request_timeout_seconds", 10.0)),
            node_name=raw.get("node_name"),
            gang_peer_networks=raw.get("gang_peer_networks"),
            gang_port_range=raw.get("gang_port_range", DEFAULT_GANG_PORT_RANGE),
        )
    except KeyError as exc:
        raise ConfigError(f"{path} is missing {exc.args[0]!r}") from None


def save_config(data_dir: Path, config: AgentConfig) -> Path:
    # json.dumps produces valid TOML basic strings (including Windows paths).
    lines = [
        "# UDCS node agent configuration",
        f"controller_url = {json.dumps(config.controller_url)}",
        f"allow_insecure_http = {'true' if config.allow_insecure_http else 'false'}",
        f"request_timeout_seconds = {config.request_timeout_seconds}",
    ]
    if config.ca_bundle is not None:
        lines.append(f"ca_bundle = {json.dumps(str(Path(config.ca_bundle).resolve()))}")
    if config.node_name:
        lines.append(f"node_name = {json.dumps(config.node_name)}")
    if config.gang_peer_networks is not None:
        lines.append(f"gang_peer_networks = {json.dumps(list(config.gang_peer_networks))}")
    if config.gang_port_range != DEFAULT_GANG_PORT_RANGE:
        lines.append(f"gang_port_range = {json.dumps(config.gang_port_range)}")
    data_dir.mkdir(parents=True, exist_ok=True)
    path = data_dir / CONFIG_FILENAME
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path
