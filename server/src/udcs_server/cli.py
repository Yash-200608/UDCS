"""`udcs-server`: administrator commands for an installed UDCS server.

udcs-server renew-tls     new CA and certificate (installer-generated TLS only)
udcs-server --version
"""

from __future__ import annotations

import argparse
import sys
from datetime import UTC, datetime

from udcs_server import __version__, tls
from udcs_server.configure import SERVICES
from udcs_server.paths import Layout
from udcs_server.winops import RealWinOps, WinOps


def renew_tls(layout: Layout, ops: WinOps, *, server_name: str, now: datetime) -> int:
    if not layout.ca_thumbprint_file.is_file():
        print(
            "This server uses a supplied certificate; replace server.pem and server.key "
            "yourself, then restart the services.",
            file=sys.stderr,
        )
        return 2
    old = layout.ca_thumbprint_file.read_text(encoding="ascii").strip()
    for name in reversed(SERVICES):
        ops.stop_service(name)
    result = tls.generate(layout.tls, server_name=server_name, now=now)
    if old:
        ops.remove_root_ca(old)
    layout.ca_thumbprint_file.write_text(result.ca_thumbprint_sha1 + "\n", encoding="ascii")
    ops.import_root_ca(result.ca_pem)
    for name in SERVICES:
        ops.start_service(name)
    print(f"New certificate issued (valid 2 years). Lab PCs need the new ca.pem: {result.ca_pem}")
    return 0


def _server_name(layout: Layout) -> str:
    from urllib.parse import urlsplit

    from udcs_server import envfile

    origin = envfile.read(layout.env_file("portal")).get("UDCS_PORTAL_PUBLIC_ORIGIN", "")
    return urlsplit(origin).hostname or ""


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="udcs-server")
    parser.add_argument("--version", action="version", version=f"udcs-server {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("renew-tls", help="issue a new CA and certificate and restart the services")
    args = parser.parse_args(argv)
    layout = Layout.default()
    if args.command == "renew-tls":
        name = _server_name(layout)
        if not name:
            print("cannot read the server name from portal.env", file=sys.stderr)
            return 2
        return renew_tls(layout, RealWinOps(), server_name=name, now=datetime.now(UTC))
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
