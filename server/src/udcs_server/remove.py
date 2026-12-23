"""The server MSI's uninstall step (deferred, as SYSTEM).

    python.exe -I -m udcs_server.remove [--remove-data]

Stops and deletes the three services, deletes the firewall rules, and removes the
installer-generated CA from the machine Root store (only the one whose thumbprint was
recorded at install). Data under ProgramData stays unless --remove-data.
"""

from __future__ import annotations

import argparse
import shutil

from udcs_server.configure import CONSOLE, CONTROLLER, PORTAL, say
from udcs_server.paths import Layout
from udcs_server.winops import RealWinOps, WinOps

FIREWALL_PREFIXES = ("UDCS Portal (TCP ", "UDCS Controller (TCP ", "UDCS Console (TCP ")


def run(layout: Layout, ops: WinOps, *, remove_data: bool) -> None:
    for name in (CONSOLE, PORTAL, CONTROLLER):
        ops.stop_service(name)
        ops.delete_service(name)
    for rule in _rule_names(layout):
        ops.delete_firewall_rule(rule)
    if layout.ca_thumbprint_file.is_file():
        thumb = layout.ca_thumbprint_file.read_text(encoding="ascii").strip()
        if thumb:
            ops.remove_root_ca(thumb)
    for title in ("UDCS Portal", "UDCS Console"):
        (layout.start_menu / f"{title}.url").unlink(missing_ok=True)
    if remove_data and layout.data.exists():
        shutil.rmtree(layout.data)
        say("data removed")
    say("removed")


def _rule_names(layout: Layout) -> list[str]:
    """The three rule names, with the ports configure used (read back from the env files)."""
    from udcs_server import envfile

    ports = {
        "UDCS Portal (TCP ": envfile.read(layout.env_file("portal")).get("UDCS_PORTAL_PORT", "443"),
        "UDCS Controller (TCP ": envfile.read(layout.env_file("controller")).get(
            "UDCS_SERVER_PORT", "8443"
        ),
        "UDCS Console (TCP ": envfile.read(layout.env_file("console")).get(
            "UDCS_CONSOLE_PORT", "8444"
        ),
    }
    return [f"{prefix}{ports[prefix]})" for prefix in FIREWALL_PREFIXES]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="udcs_server.remove")
    parser.add_argument("--remove-data", action="store_true")
    args = parser.parse_args(argv)
    run(Layout.default(), RealWinOps(), remove_data=args.remove_data)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
