"""The server MSI's configuration step (deferred, as SYSTEM). Safe to run again.

    python.exe -I -m udcs_server.configure --server-name NAME [--database-url URL]
        [--cert-file F --key-file F] [--console-scope localsubnet|any]
        [--portal-port 443] [--controller-port 8443] [--console-port 8444]

Order, and why:
 0. stop our own services, so an upgrade or rerun frees its own ports;
 1. port pre-check: fail before changing anything if a port is taken;
 2. folders;
 3. TLS: the supplied certificate, or one generated once and never overwritten;
 4. settings files (an existing value always wins, so upgrades keep settings);
 5. database migration;
 6. setup code, only while no user exists; leftovers removed once one does;
 7. services (before ACLs: the NT SERVICE\\ virtual accounts exist only once the service
    does);
 8. ACLs;
 9. firewall rules;
10. start the services.

Never prints or logs the database URL: the MSI log captures this process's output.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import os
import re
import secrets
import shutil
import socket
import stat
import sys
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from udcs_server import envfile, tls
from udcs_server.paths import Layout
from udcs_server.winops import FirewallRule, Grant, RealWinOps, ServiceDef, WinOps

CONTROLLER, PORTAL, CONSOLE = "UDCSController", "UDCSPortal", "UDCSConsole"
SERVICES = (CONTROLLER, PORTAL, CONSOLE)
ENV_NAMES = {CONTROLLER: "controller", PORTAL: "portal", CONSOLE: "console"}
TRUSTED_PROXIES = "127.0.0.1/32,::1/128"


@dataclass(frozen=True)
class Options:
    server_name: str = ""
    database_url: str = ""
    cert_file: str = ""
    key_file: str = ""
    console_scope: str = "localsubnet"
    portal_port: int = 443
    controller_port: int = 8443
    console_port: int = 8444

    @property
    def name(self) -> str:
        return (self.server_name or socket.getfqdn() or socket.gethostname()).strip().lower()

    @property
    def supplied_cert(self) -> bool:
        return bool(self.cert_file and self.key_file)


def say(message: str) -> None:
    print(f"udcs-server configure: {message}", flush=True)


def fail(message: str, code: int = 2) -> None:
    print(message, file=sys.stderr, flush=True)
    raise SystemExit(code)


def account(service: str) -> str:
    return f"NT SERVICE\\{service}"


def _origin(name: str, port: int) -> str:
    return f"https://{name}" if port == 443 else f"https://{name}:{port}"


# -- checks before anything changes ----------------------------------------------------------

_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_HOSTNAME = re.compile(rf"^(?=.{{1,253}}$){_LABEL}(?:\.{_LABEL})*$")


def validate(opts: Options) -> None:
    """Refuse values that would break the command line, the origins or the certificate."""
    if opts.server_name and not _HOSTNAME.fullmatch(opts.server_name.strip().lower()):
        fail("SERVER_NAME must be a DNS name (letters, digits, hyphens and dots).")
    for label, value in (
        ("DATABASE_URL", opts.database_url),
        ("CERT_FILE", opts.cert_file),
        ("KEY_FILE", opts.key_file),
    ):
        if '"' in value or value.endswith("\\"):
            fail(f"{label} may not contain a double quote or end with a backslash.")
    if opts.console_scope not in ("localsubnet", "any"):
        fail("CONSOLE_SCOPE must be localsubnet or any.")
    if bool(opts.cert_file) != bool(opts.key_file):
        fail("CERT_FILE and KEY_FILE must be given together.")


def _is_reparse_point(path: Path) -> bool:
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return False
    attrs = getattr(st, "st_file_attributes", 0)
    return bool(attrs & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)) or stat.S_ISLNK(
        st.st_mode
    )


def check_tree(layout: Layout, ops: WinOps) -> None:
    """Configure runs as SYSTEM: never follow a link planted in or above the data folder,
    and never trust a tree that a non-administrator created or owns."""
    for path in (layout.data, *layout.data.parents[:2]):
        if _is_reparse_point(path):
            fail(f"{path} is a link or junction; remove it and run the installer again.")
    if layout.data.exists():
        for found in layout.data.rglob("*"):
            if _is_reparse_point(found):
                fail(f"{found} is a link or junction; remove it and run the installer again.")
        foreign = ops.foreign_owners(layout.data)
        if foreign:
            fail(
                f"{layout.data} holds files that were not created by an administrator or a "
                f"UDCS service (for example {foreign[0]}). Remove the folder, or have an "
                "administrator check it, then run the installer again."
            )


def effective(opts: Options, layout: Layout) -> Options:
    """On a rerun (repair, upgrade) the installed ports and console scope win over the MSI's
    defaults, so a repair never moves ports or reopens the console."""
    controller = envfile.read(layout.env_file("controller"))
    portal = envfile.read(layout.env_file("portal"))
    console = envfile.read(layout.env_file("console"))
    if not (controller or portal or console):
        return opts

    def port(env: dict, key: str, default: int) -> int:
        try:
            return int(env.get(key, default))
        except ValueError:
            return default

    from dataclasses import replace

    return replace(
        opts,
        portal_port=port(portal, "UDCS_PORTAL_PORT", opts.portal_port),
        controller_port=port(controller, "UDCS_SERVER_PORT", opts.controller_port),
        console_port=port(console, "UDCS_CONSOLE_PORT", opts.console_port),
        console_scope=controller.get("UDCS_SERVER_CONSOLE_SCOPE", opts.console_scope),
    )


# -- steps ------------------------------------------------------------------------------------


def check_ports(opts: Options, ops: WinOps) -> None:
    for port, prop in (
        (opts.portal_port, "PORTAL_PORT"),
        (opts.controller_port, "CONTROLLER_PORT"),
        (opts.console_port, "CONSOLE_PORT"),
    ):
        owner = ops.port_owner(port)
        if owner:
            fail(f"Port {port} is in use by {owner}; set {prop} to another port.")


def make_dirs(layout: Layout) -> None:
    for d in (
        layout.config,
        layout.data_dir,
        layout.blobs,
        layout.tls,
        layout.logs,
        layout.tmp_portal,
    ):
        d.mkdir(parents=True, exist_ok=True)


def setup_tls(opts: Options, layout: Layout, ops: WinOps, now: datetime) -> None:
    cert, key = layout.tls / "server.pem", layout.tls / "server.key"
    if opts.supplied_cert:
        shutil.copyfile(opts.cert_file, cert)
        shutil.copyfile(opts.key_file, key)
        say("using the supplied certificate")
        return
    if cert.is_file() and key.is_file():
        say("keeping the existing certificate")
    else:
        result = tls.generate(layout.tls, server_name=opts.name, now=now)
        layout.ca_thumbprint_file.write_text(result.ca_thumbprint_sha1 + "\n", encoding="ascii")
        say("generated a certificate (valid 2 years)")
    ca = layout.tls / "ca.pem"
    if layout.ca_thumbprint_file.is_file() and ca.is_file():
        recorded = layout.ca_thumbprint_file.read_text(encoding="ascii").strip().upper()
        if tls.thumbprint(ca) == recorded:
            ops.import_root_ca(ca)  # idempotent; only the CA this installer generated
        else:
            say("ca.pem does not match the recorded CA; not adding it to the Root store")


def write_env(opts: Options, layout: Layout) -> None:
    cert, key = str(layout.tls / "server.pem"), str(layout.tls / "server.key")
    db = opts.database_url or f"sqlite:///{layout.database.as_posix()}"
    envfile.merge_write(
        layout.env_file("controller"),
        {
            "UDCS_DATABASE_URL": db,
            "UDCS_BLOB_DIR": str(layout.blobs),
            "UDCS_TRUSTED_PROXIES": TRUSTED_PROXIES,
            "UDCS_LOG_JSON": "true",
            "UDCS_SETUP_HASH_FILE": str(layout.setup_hash),
            "UDCS_SETUP_CODE_FILE": str(layout.setup_code),
            "UDCS_SERVER_HOST": "0.0.0.0",  # noqa: S104 (a server; the firewall scopes it)
            "UDCS_SERVER_PORT": str(opts.controller_port),
            "UDCS_SERVER_CONSOLE_SCOPE": opts.console_scope,
            "UDCS_SERVER_SSL_CERTFILE": cert,
            "UDCS_SERVER_SSL_KEYFILE": key,
        },
        keep_existing=True,
    )
    if opts.supplied_cert:
        # A campus certificate need not name localhost, so the web apps call the controller
        # by the server's own name and trust the system's CA bundle.
        controller_url, ca = f"https://{opts.name}:{opts.controller_port}", None
    else:
        controller_url, ca = f"https://localhost:{opts.controller_port}", str(layout.tls / "ca.pem")
    for prefix, svc, port, extra in (
        ("UDCS_PORTAL_", "portal", opts.portal_port, {"TMP_DIR": str(layout.tmp_portal)}),
        ("UDCS_CONSOLE_", "console", opts.console_port, {"SETUP_ROUTE_ENABLED": "true"}),
    ):
        values = {
            "CONTROLLER_URL": controller_url,
            "PUBLIC_ORIGIN": _origin(opts.name, port),
            "HOST": "0.0.0.0",  # noqa: S104 (a server; the firewall scopes it)
            "PORT": str(port),
            "SSL_CERTFILE": cert,
            "SSL_KEYFILE": key,
            "LOG_JSON": "true",
            **extra,
        }
        if ca:
            values["CA_BUNDLE"] = ca
        envfile.merge_write(
            layout.env_file(svc), {prefix + k: v for k, v in values.items()}, keep_existing=True
        )


def _database_url(layout: Layout) -> str:
    return envfile.read(layout.env_file("controller"))["UDCS_DATABASE_URL"]


def migrate_and_count_users(layout: Layout) -> int:
    from sqlalchemy import func, select

    from udcs_controller.auth.models import User
    from udcs_controller.database import registry  # noqa: F401  (populates metadata)
    from udcs_controller.database.migrate import upgrade_to_head
    from udcs_controller.database.session import create_db_engine, make_sessionmaker

    engine = create_db_engine(_database_url(layout))
    try:
        try:
            upgrade_to_head(engine)
        except Exception as exc:  # noqa: BLE001 (re-raised below, redacted)
            # The exception text can carry the URL (with its password): never re-raise it.
            raise RuntimeError(f"database migration failed ({type(exc).__name__})") from None
        with make_sessionmaker(engine)() as db:
            return int(db.scalar(select(func.count()).select_from(User)) or 0)
    finally:
        engine.dispose()


def new_setup_code() -> str:
    raw = base64.b32encode(secrets.token_bytes(16)).decode("ascii").rstrip("=")
    return "-".join(raw[i : i + 4] for i in range(0, len(raw), 4))


def setup_code(layout: Layout, users: int) -> None:
    if users:
        for path in (layout.setup_code, layout.setup_hash):
            path.unlink(missing_ok=True)
        return
    if layout.setup_hash.is_file() and layout.setup_code.is_file():
        return  # still pending: keep the code the administrator may already have
    code = new_setup_code()
    digest = hashlib.sha256(code.replace("-", "").encode("ascii")).hexdigest()
    layout.setup_hash.write_text(digest + "\n", encoding="ascii")
    layout.setup_code.write_text(code + "\n", encoding="ascii")
    say(f"setup code written to {layout.setup_code}")


def service_defs(layout: Layout) -> list[ServiceDef]:
    run = layout.program / "run_service.py"
    about = {
        CONTROLLER: ("UDCS Controller", "UDCS controller API for lab agents and the web apps."),
        PORTAL: ("UDCS Portal", "UDCS research portal for students and researchers."),
        CONSOLE: ("UDCS Console", "UDCS operations console for IT administrators."),
    }
    return [
        ServiceDef(
            name=name,
            display_name=about[name][0],
            description=about[name][1],
            command=f'"{layout.python}" -I "{run}" {name}',
            depends_on=() if name == CONTROLLER else (CONTROLLER,),
        )
        for name in SERVICES
    ]


def apply_acls(layout: Layout, ops: WinOps) -> None:
    c, p, k = account(CONTROLLER), account(PORTAL), account(CONSOLE)
    traverse = [Grant(a, "RX", inherit=False) for a in (c, p, k)]
    ops.set_acl(layout.data, traverse)
    ops.set_acl(layout.config, traverse)
    ops.set_acl(layout.env_file("controller"), [Grant(c, "R", inherit=False)])
    ops.set_acl(layout.env_file("portal"), [Grant(p, "R", inherit=False)])
    ops.set_acl(layout.env_file("console"), [Grant(k, "R", inherit=False)])
    ops.set_acl(layout.data_dir, [Grant(c, "M")])
    ops.set_acl(layout.tls, [Grant(a, "R") for a in (c, p, k)])
    if (layout.tls / "ca.pem").is_file():
        ops.set_acl(layout.tls / "ca.pem", [Grant("*S-1-5-32-545", "R", inherit=False)])
    ops.set_acl(layout.logs, [Grant(a, "M") for a in (c, p, k)])
    ops.set_acl(layout.tmp_portal.parent, [Grant(p, "RX", inherit=False)])
    ops.set_acl(layout.tmp_portal, [Grant(p, "M")])
    # The controller reads the hash and deletes both files after setup; it never needs to
    # read the plain code.
    if layout.setup_hash.is_file():
        ops.set_acl(layout.setup_hash, [Grant(c, "R,D", inherit=False)])
    if layout.setup_code.is_file():
        ops.set_acl(layout.setup_code, [Grant(c, "D", inherit=False)])


def firewall_rules(opts: Options) -> list[FirewallRule]:
    return [
        FirewallRule(f"UDCS Portal (TCP {opts.portal_port})", opts.portal_port, "any"),
        FirewallRule(f"UDCS Controller (TCP {opts.controller_port})", opts.controller_port, "any"),
        FirewallRule(
            f"UDCS Console (TCP {opts.console_port})", opts.console_port, opts.console_scope
        ),
    ]


def write_links(opts: Options, layout: Layout) -> None:
    """Portal and console links in the all-users Start menu. Written here, not by the MSI,
    because only this step knows the final server name (it may default to the FQDN)."""
    layout.start_menu.mkdir(parents=True, exist_ok=True)
    for title, port in (("UDCS Portal", opts.portal_port), ("UDCS Console", opts.console_port)):
        body = "[InternetShortcut]\r\n" + f"URL={_origin(opts.name, port)}/\r\n"
        (layout.start_menu / f"{title}.url").write_bytes(body.encode("ascii"))


def run(opts: Options, layout: Layout, ops: WinOps, *, now: datetime) -> None:
    validate(opts)
    check_tree(layout, ops)
    opts = effective(opts, layout)
    for name in SERVICES:
        ops.stop_service(name)
    check_ports(opts, ops)
    # Lock the data folder down (owner, inheritance, planted entries) before any setting,
    # key or setup code is written into it; service grants are added after the services
    # exist (their virtual accounts can't be named before).
    layout.data.mkdir(parents=True, exist_ok=True)
    ops.secure_root(layout.data)
    make_dirs(layout)
    setup_tls(opts, layout, ops, now)
    write_env(opts, layout)
    users = migrate_and_count_users(layout)
    setup_code(layout, users)
    for svc in service_defs(layout):
        ops.install_service(svc)
    apply_acls(layout, ops)
    for rule in firewall_rules(opts):
        ops.set_firewall_rule(rule)
    write_links(opts, layout)
    for name in SERVICES:
        ops.start_service(name)
    say("done")


def parse(argv: list[str] | None = None) -> Options:
    """The MSI's command line as Options. Empty values (unset MSI properties) take defaults."""
    parser = argparse.ArgumentParser(prog="udcs_server.configure")
    parser.add_argument("--server-name", default="")
    parser.add_argument("--database-url", default="")
    parser.add_argument("--cert-file", default="")
    parser.add_argument("--key-file", default="")
    parser.add_argument("--console-scope", default="localsubnet")
    parser.add_argument("--portal-port", type=_port, default=443)
    parser.add_argument("--controller-port", type=_port, default=8443)
    parser.add_argument("--console-port", type=_port, default=8444)
    args = parser.parse_args(argv)
    return Options(
        server_name=args.server_name,
        database_url=args.database_url,
        cert_file=args.cert_file,
        key_file=args.key_file,
        console_scope=(args.console_scope or "localsubnet").lower(),
        portal_port=args.portal_port,
        controller_port=args.controller_port,
        console_port=args.console_port,
    )


def _port(value: str) -> int:
    port = int(value)
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError(f"not a TCP port: {value}")
    return port


class _Tee:
    """Copies a stream into the configure log (the MSI runs configure silently)."""

    def __init__(self, stream, log) -> None:
        self._stream, self._log = stream, log

    def write(self, text: str) -> int:
        self._log.write(text)
        self._log.flush()
        return self._stream.write(text) if self._stream else len(text)

    def flush(self) -> None:
        if self._stream:
            self._stream.flush()


def main(argv: list[str] | None = None) -> int:
    layout = Layout.default()
    layout.logs.mkdir(parents=True, exist_ok=True)
    stdout, stderr = sys.stdout, sys.stderr
    with (layout.logs / "configure.log").open("a", encoding="utf-8") as log:
        log.write(f"--- configure {datetime.now(UTC).isoformat(timespec='seconds')}" + "\n")
        sys.stdout, sys.stderr = _Tee(stdout, log), _Tee(stderr, log)
        try:
            run(parse(argv), layout, RealWinOps(), now=datetime.now(UTC))
        except SystemExit:
            raise
        except Exception as exc:  # record why in the log, then fail the install
            print(f"configure failed: {type(exc).__name__}: {exc}", file=sys.stderr)
            raise SystemExit(1) from exc
        finally:
            sys.stdout, sys.stderr = stdout, stderr
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
