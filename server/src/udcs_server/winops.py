"""Every change configure/remove makes to Windows itself, behind one small interface.

The command lines are built by pure functions (unit-tested for exact argv); `RealWinOps`
only runs them. Nothing here passes through MSI property formatting: the MSI calls
`python.exe -I -m udcs_server.configure` and this module builds the rest at run time.
"""

from __future__ import annotations

import csv
import io
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

SYSTEM = "*S-1-5-18"
ADMINS = "*S-1-5-32-544"
USERS = "*S-1-5-32-545"


@dataclass(frozen=True)
class ServiceDef:
    name: str
    display_name: str
    description: str
    command: str  # full binPath, already quoted
    depends_on: tuple[str, ...] = ()

    @property
    def account(self) -> str:
        return f"NT SERVICE\\{self.name}"


@dataclass(frozen=True)
class FirewallRule:
    name: str
    port: int
    remote: str  # "any" or "localsubnet"


@dataclass(frozen=True)
class Grant:
    """One icacls grant. `inherit` adds (OI)(CI) so files below get it too."""

    principal: str
    rights: str  # F, M, RX, R
    inherit: bool = True

    def spec(self) -> str:
        flags = "(OI)(CI)" if self.inherit else ""
        return f"{self.principal}:{flags}({self.rights})"


# -- pure command builders -----------------------------------------------------------------


def icacls_args(path: Path, grants: list[Grant], *, directory: bool = True) -> list[str]:
    """Replace the ACL: no inherited entries, SYSTEM and Administrators full, plus grants.

    (OI)(CI) are only meaningful on a folder: on a file the ACE has no effect on the file
    itself, so a file gets plain (F) for SYSTEM and Administrators, and inheritable grants
    on a file are refused rather than silently ignored."""
    if not directory and any(g.inherit for g in grants):
        raise ValueError(f"inheritable grant on a file: {path}")
    base = [Grant(SYSTEM, "F", inherit=directory), Grant(ADMINS, "F", inherit=directory)]
    args = ["icacls", str(path), "/inheritance:r"]
    for grant in base + grants:
        args += ["/grant:r", grant.spec()]
    return args


def secure_root_commands(root: Path) -> list[list[str]]:
    """Make `root` and everything below it belong to Administrators and admit only SYSTEM
    and Administrators, before anything is written into it. Defeats a tree a non-admin
    created in advance (ProgramData lets Users create folders): ownership is taken back,
    every planted explicit entry is reset away, and inheritance from ProgramData is cut.
    /L acts on symbolic links themselves, never on their targets."""
    target = str(root)
    return [
        ["icacls", target, "/setowner", ADMINS, "/T", "/C", "/L"],
        ["icacls", target, "/reset", "/T", "/C", "/L"],
        icacls_args(root, []),
    ]


def sc_create_args(svc: ServiceDef, *, exists: bool) -> list[str]:
    args = ["sc.exe", "config" if exists else "create", svc.name]
    args += ["binPath=", svc.command, "start=", "delayed-auto", "obj=", svc.account]
    args += ["DisplayName=", svc.display_name]
    args += ["depend=", "/".join(svc.depends_on) if svc.depends_on else "/"]
    return args


def sc_failure_args(name: str) -> list[str]:
    return [
        "sc.exe",
        "failure",
        name,
        "reset=",
        "86400",
        "actions=",
        "restart/10000/restart/30000/restart/60000",
    ]


def firewall_add_args(rule: FirewallRule) -> list[str]:
    return [
        "netsh",
        "advfirewall",
        "firewall",
        "add",
        "rule",
        f"name={rule.name}",
        "dir=in",
        "action=allow",
        "protocol=TCP",
        f"localport={rule.port}",
        "profile=any",
        f"remoteip={rule.remote}",
    ]


def firewall_delete_args(name: str) -> list[str]:
    return ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={name}"]


def certutil_add_root_args(ca_pem: Path) -> list[str]:
    return ["certutil", "-f", "-addstore", "Root", str(ca_pem)]


def certutil_del_root_args(thumbprint: str) -> list[str]:
    if not re.fullmatch(r"[0-9A-F]{40}", thumbprint):
        raise ValueError("not a SHA-1 thumbprint")
    return ["certutil", "-delstore", "Root", thumbprint]


# Listening sockets have no remote end. Matched on that, not on the state word, which
# netstat translates ("LISTENING", "ABHÖREN", "ÉCOUTE", ...).
_LISTEN = re.compile(r"^\s*TCP\s+(\S+):(\d+)\s+(?:0\.0\.0\.0:0|\[::\]:0)\s+\S+\s+(\d+)\s*$")


def parse_netstat_listeners(text: str) -> dict[int, int]:
    """{port: pid} for every listening TCP socket in `netstat -ano -p TCP`/`TCPv6` output."""
    out: dict[int, int] = {}
    for line in text.splitlines():
        match = _LISTEN.match(line)
        if match:
            out.setdefault(int(match.group(2)), int(match.group(3)))
    return out


def parse_tasklist_name(text: str) -> str | None:
    for row in csv.reader(io.StringIO(text)):
        if len(row) >= 2 and row[1].isdigit():
            return row[0]
    return None


# -- the interface configure/remove use ----------------------------------------------------


class WinOps(Protocol):
    def port_owner(self, port: int) -> str | None: ...
    def foreign_owners(self, path: Path) -> list[str]: ...
    def secure_root(self, path: Path) -> None: ...
    def set_acl(self, path: Path, grants: list[Grant]) -> None: ...
    def service_exists(self, name: str) -> bool: ...
    def install_service(self, svc: ServiceDef) -> None: ...
    def start_service(self, name: str) -> None: ...
    def stop_service(self, name: str) -> None: ...
    def delete_service(self, name: str) -> None: ...
    def set_firewall_rule(self, rule: FirewallRule) -> None: ...
    def delete_firewall_rule(self, name: str) -> None: ...
    def import_root_ca(self, ca_pem: Path) -> None: ...
    def remove_root_ca(self, thumbprint: str) -> None: ...


class CommandFailed(RuntimeError):
    pass


def _run(args: list[str], *, check: bool = True) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(args, capture_output=True, text=True, check=False)  # noqa: S603
    if check and result.returncode != 0:
        detail = (result.stdout + result.stderr).strip()[-400:]
        raise CommandFailed(f"{args[0]} {args[1] if len(args) > 1 else ''} failed: {detail}")
    return result


class RealWinOps:
    def port_owner(self, port: int) -> str | None:
        listeners: dict[int, int] = {}
        for proto in ("TCP", "TCPv6"):
            listeners.update(parse_netstat_listeners(_run(["netstat", "-ano", "-p", proto]).stdout))
        pid = listeners.get(port)
        if pid is None:
            return None
        listing = _run(["tasklist", "/FI", f"PID eq {pid}", "/FO", "CSV", "/NH"], check=False)
        return f"{parse_tasklist_name(listing.stdout) or 'an unknown process'} (PID {pid})"

    def foreign_owners(self, path: Path) -> list[str]:
        """Paths under `path` (itself included) owned by anyone other than SYSTEM, the
        Administrators group or a service SID (S-1-5-80-*)."""
        import win32security  # pywin32; Windows only

        trusted = {"S-1-5-18", "S-1-5-32-544"}
        found: list[str] = []
        for item in (path, *path.rglob("*")):
            sd = win32security.GetFileSecurity(str(item), win32security.OWNER_SECURITY_INFORMATION)
            sid = win32security.ConvertSidToStringSid(sd.GetSecurityDescriptorOwner())
            if sid not in trusted and not sid.startswith("S-1-5-80-"):
                found.append(str(item))
        return found

    def secure_root(self, path: Path) -> None:
        for args in secure_root_commands(path):
            _run(args)

    def set_acl(self, path: Path, grants: list[Grant]) -> None:
        _run(icacls_args(path, grants, directory=Path(path).is_dir()))

    def service_exists(self, name: str) -> bool:
        return _run(["sc.exe", "query", name], check=False).returncode == 0

    def install_service(self, svc: ServiceDef) -> None:
        _run(sc_create_args(svc, exists=self.service_exists(svc.name)))
        _run(["sc.exe", "description", svc.name, svc.description])
        _run(sc_failure_args(svc.name))
        _run(["sc.exe", "failureflag", svc.name, "1"])

    def start_service(self, name: str) -> None:
        _run(["sc.exe", "start", name])

    def stop_service(self, name: str) -> None:
        if self.service_exists(name):
            _run(["net", "stop", name, "/y"], check=False)  # already stopped is fine

    def delete_service(self, name: str) -> None:
        if self.service_exists(name):
            _run(["sc.exe", "delete", name])

    def set_firewall_rule(self, rule: FirewallRule) -> None:
        self.delete_firewall_rule(rule.name)
        _run(firewall_add_args(rule))

    def delete_firewall_rule(self, name: str) -> None:
        _run(firewall_delete_args(name), check=False)  # "no rules match" is fine

    def import_root_ca(self, ca_pem: Path) -> None:
        _run(certutil_add_root_args(ca_pem))

    def remove_root_ca(self, thumbprint: str) -> None:
        _run(certutil_del_root_args(thumbprint), check=False)
