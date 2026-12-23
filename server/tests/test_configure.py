from __future__ import annotations

import hashlib
import logging
from datetime import UTC, datetime
from pathlib import Path

import pytest
from sqlalchemy import select
from udcs_server import configure, envfile, remove
from udcs_server.paths import Layout
from udcs_server.winops import FirewallRule

from udcs_controller.auth.models import User
from udcs_controller.auth.permissions import Role
from udcs_controller.auth.service import create_user
from udcs_controller.database.session import create_db_engine, make_sessionmaker

NOW = datetime(2026, 12, 4, 12, 0, tzinfo=UTC)


class FakeOps:
    def __init__(self, owners: dict[int, str] | None = None) -> None:
        self.calls: list[tuple] = []
        self.owners = owners or {}
        self.services: set[str] = set()
        self.foreign: list[str] = []

    def _log(self, *call):
        self.calls.append(call)

    def port_owner(self, port):
        return self.owners.get(port)

    def set_acl(self, path, grants):
        self._log("acl", Path(path))

    def service_exists(self, name):
        return name in self.services

    def install_service(self, svc):
        self.services.add(svc.name)
        self._log("install", svc.name)

    def start_service(self, name):
        self._log("start", name)

    def stop_service(self, name):
        self._log("stop", name)

    def delete_service(self, name):
        self.services.discard(name)
        self._log("delete", name)

    def set_firewall_rule(self, rule: FirewallRule):
        self._log("fw", rule.name, rule.port, rule.remote)

    def delete_firewall_rule(self, name):
        self._log("fw-del", name)

    def foreign_owners(self, path):
        return list(self.foreign)

    def secure_root(self, path):
        self._log("secure-root", Path(path))

    def import_root_ca(self, ca_pem):
        self._log("ca-add", Path(ca_pem).name)

    def remove_root_ca(self, thumbprint):
        self._log("ca-del", thumbprint)

    def kinds(self):
        return [c[0] for c in self.calls]


@pytest.fixture
def layout(tmp_path) -> Layout:
    program = tmp_path / "Program Files" / "UDCS" / "Server"
    (program / "python").mkdir(parents=True)
    return Layout(program=program, data=tmp_path / "ProgramData" / "UDCS" / "Server")


def opts(**kw) -> configure.Options:
    return configure.Options(**({"server_name": "udcs.campus.test"} | kw))


def _users(layout) -> list[str]:
    engine = create_db_engine(f"sqlite:///{layout.database.as_posix()}")
    with make_sessionmaker(engine)() as db:
        names = [u.username for u in db.scalars(select(User))]
    engine.dispose()
    return names


def _add_user(layout):
    engine = create_db_engine(f"sqlite:///{layout.database.as_posix()}")
    with make_sessionmaker(engine)() as db:
        create_user(db, username="it", display_name="IT", password="x" * 12, role=Role.ADMIN)
        db.commit()
    engine.dispose()


def test_fresh_configure_order_of_operations(layout):
    ops = FakeOps()
    configure.run(opts(), layout, ops, now=NOW)
    kinds = ops.kinds()
    # stop before the port check, services registered before ACLs (virtual accounts must
    # exist), firewall before start, start last
    assert kinds.index("install") < kinds.index("acl")
    assert kinds.index("fw") < kinds.index("start")
    assert kinds[-3:] == ["start", "start", "start"]
    assert [c[1] for c in ops.calls if c[0] == "start"] == [
        "UDCSController",
        "UDCSPortal",
        "UDCSConsole",
    ]
    assert ("ca-add", "ca.pem") in ops.calls
    assert layout.database.is_file()
    for svc in ("controller", "portal", "console"):
        assert layout.env_file(svc).is_file()
    assert (layout.tls / "server.key").is_file()


def test_env_files_contents(layout):
    configure.run(opts(), layout, FakeOps(), now=NOW)
    c = envfile.read(layout.env_file("controller"))
    p = envfile.read(layout.env_file("portal"))
    k = envfile.read(layout.env_file("console"))
    assert c["UDCS_DATABASE_URL"].startswith("sqlite:///")
    assert c["UDCS_TRUSTED_PROXIES"] == "127.0.0.1/32,::1/128"
    assert c["UDCS_SETUP_HASH_FILE"] == str(layout.setup_hash)
    assert c["UDCS_SERVER_PORT"] == "8443"
    assert p["UDCS_PORTAL_PUBLIC_ORIGIN"] == "https://udcs.campus.test"
    assert p["UDCS_PORTAL_CONTROLLER_URL"] == "https://localhost:8443"
    assert p["UDCS_PORTAL_CA_BUNDLE"] == str(layout.tls / "ca.pem")
    assert p["UDCS_PORTAL_PORT"] == "443" and p["UDCS_PORTAL_HOST"] == "0.0.0.0"  # noqa: S104
    assert k["UDCS_CONSOLE_PUBLIC_ORIGIN"] == "https://udcs.campus.test:8444"
    assert k["UDCS_CONSOLE_SETUP_ROUTE_ENABLED"] == "true"


def test_configure_rerun_keeps_everything(layout):
    configure.run(opts(), layout, FakeOps(), now=NOW)
    _add_user(layout)
    key = (layout.tls / "server.key").read_bytes()
    thumb = layout.ca_thumbprint_file.read_text()
    env = layout.env_file("portal").read_text()
    configure.run(opts(server_name="other.name"), layout, FakeOps(), now=NOW)
    assert (layout.tls / "server.key").read_bytes() == key
    assert layout.ca_thumbprint_file.read_text() == thumb
    assert layout.env_file("portal").read_text() == env
    assert _users(layout) == ["it"]
    assert not layout.setup_code.exists() and not layout.setup_hash.exists()


def test_setup_code_written_only_when_no_users(layout):
    configure.run(opts(), layout, FakeOps(), now=NOW)
    code = layout.setup_code.read_text(encoding="ascii").strip()
    normal = code.replace("-", "")
    assert len(normal) == 26  # 128 bits, base32, unpadded
    assert layout.setup_hash.read_text().strip() == hashlib.sha256(normal.encode()).hexdigest()
    # a rerun while setup is still pending keeps the same code
    configure.run(opts(), layout, FakeOps(), now=NOW)
    assert layout.setup_code.read_text(encoding="ascii").strip() == code


def test_leftover_setup_files_removed_when_users_exist(layout):
    configure.run(opts(), layout, FakeOps(), now=NOW)
    _add_user(layout)
    configure.run(opts(), layout, FakeOps(), now=NOW)
    assert not layout.setup_code.exists() and not layout.setup_hash.exists()


def test_port_in_use_message(layout, capsys):
    ops = FakeOps(owners={443: "w3wp.exe (PID 4)"})
    with pytest.raises(SystemExit) as exc:
        configure.run(opts(), layout, ops, now=NOW)
    assert exc.value.code == 2
    assert "Port 443 is in use by w3wp.exe (PID 4); set PORTAL_PORT to another port." in (
        capsys.readouterr().err
    )
    assert "install" not in ops.kinds()


def test_custom_ports_flow_into_env_and_firewall(layout):
    ops = FakeOps()
    configure.run(opts(portal_port=8080, console_port=9444), layout, ops, now=NOW)
    p = envfile.read(layout.env_file("portal"))
    assert p["UDCS_PORTAL_PUBLIC_ORIGIN"] == "https://udcs.campus.test:8080"
    assert ("fw", "UDCS Portal (TCP 8080)", 8080, "any") in ops.calls


def test_firewall_profiles_and_console_scope(layout):
    ops = FakeOps()
    configure.run(opts(), layout, ops, now=NOW)
    fw = {c[1:] for c in ops.calls if c[0] == "fw"}
    assert fw == {
        ("UDCS Portal (TCP 443)", 443, "any"),
        ("UDCS Controller (TCP 8443)", 8443, "any"),
        ("UDCS Console (TCP 8444)", 8444, "localsubnet"),
    }


def test_supplied_cert_not_imported_to_root(layout, tmp_path):
    from udcs_server.tls import generate

    campus = generate(tmp_path / "campus", server_name="udcs.campus.test", now=NOW)
    ops = FakeOps()
    configure.run(opts(cert_file=str(campus.cert), key_file=str(campus.key)), layout, ops, now=NOW)
    assert "ca-add" not in ops.kinds()
    assert (layout.tls / "server.pem").read_bytes() == campus.cert.read_bytes()
    p = envfile.read(layout.env_file("portal"))
    assert p["UDCS_PORTAL_CONTROLLER_URL"] == "https://udcs.campus.test:8443"
    assert "UDCS_PORTAL_CA_BUNDLE" not in p


def test_database_url_never_printed(layout, capsys, caplog):
    secret = "s3cr3t-Pa55"
    url = f"postgresql+psycopg://udcs:{secret}@db.campus.test/udcs"
    caplog.set_level(logging.DEBUG)
    with pytest.raises(Exception):  # noqa: B017  (no PostgreSQL here: migrate fails)
        configure.run(opts(database_url=url), layout, FakeOps(), now=NOW)
    out = capsys.readouterr()
    assert secret not in out.out + out.err
    assert secret not in caplog.text
    assert envfile.read(layout.env_file("controller"))["UDCS_DATABASE_URL"] == url


def test_remove_keeps_data_without_flag(layout):
    configure.run(opts(), layout, FakeOps(), now=NOW)
    ops = FakeOps()
    ops.services = {"UDCSController", "UDCSPortal", "UDCSConsole"}
    remove.run(layout, ops, remove_data=False)
    assert layout.database.is_file()
    assert [c[1] for c in ops.calls if c[0] == "delete"] == [
        "UDCSConsole",
        "UDCSPortal",
        "UDCSController",
    ]
    assert len([c for c in ops.calls if c[0] == "fw-del"]) == 3


def test_remove_deletes_ca_by_recorded_thumbprint(layout):
    configure.run(opts(), layout, FakeOps(), now=NOW)
    thumb = layout.ca_thumbprint_file.read_text().strip()
    ops = FakeOps()
    remove.run(layout, ops, remove_data=True)
    assert ("ca-del", thumb) in ops.calls
    assert not layout.data.exists()


def test_start_menu_links_point_at_the_server_name(layout):
    configure.run(opts(console_port=9444), layout, FakeOps(), now=NOW)
    portal = (layout.start_menu / "UDCS Portal.url").read_text(encoding="ascii")
    console = (layout.start_menu / "UDCS Console.url").read_text(encoding="ascii")
    assert "URL=https://udcs.campus.test/\r\n" in portal.replace("\n", "\r\n").replace("\r\r", "\r")
    assert "https://udcs.campus.test:9444/" in console


def test_remove_deletes_start_menu_links(layout):
    configure.run(opts(), layout, FakeOps(), now=NOW)
    remove.run(layout, FakeOps(), remove_data=False)
    assert not (layout.start_menu / "UDCS Portal.url").exists()


def test_parse_msi_command_line_with_empty_properties():
    o = configure.parse(
        [
            "--server-name",
            "",
            "--database-url",
            "",
            "--cert-file",
            "",
            "--key-file",
            "",
            "--console-scope",
            "localsubnet",
            "--portal-port",
            "443",
            "--controller-port",
            "8443",
            "--console-port",
            "8444",
        ]
    )
    assert o == configure.Options(console_scope="localsubnet")


def test_parse_rejects_bad_port():
    with pytest.raises(SystemExit):
        configure.parse(["--portal-port", "70000"])


# -- review fixes (F1, F2, F5, repair, locale) -------------------------------------------


def test_root_is_secured_before_any_secret_is_written(layout):
    ops = FakeOps()
    seen = {}

    def secure_root(path):
        seen["files"] = sorted(p.name for p in Path(path).rglob("*") if p.is_file())
        ops._log("secure-root", Path(path))

    ops.secure_root = secure_root
    configure.run(opts(), layout, ops, now=NOW)
    assert ops.kinds()[0:1] != [] and "secure-root" in ops.kinds()
    assert ops.kinds().index("secure-root") < ops.kinds().index("install")
    assert seen["files"] == []  # nothing written before the root was locked down


def test_tree_with_foreign_owner_is_refused_before_any_change(layout):
    """A non-admin can pre-create the data folder (ProgramData lets Users create folders) and
    plant a known setup code or a CA. Anything owned by someone other than SYSTEM,
    Administrators or a service account stops the install."""
    layout.config.mkdir(parents=True)
    layout.setup_hash.write_text(hashlib.sha256(b"AAAABBBB").hexdigest())
    ops = FakeOps()
    ops.foreign = [str(layout.setup_hash)]
    with pytest.raises(SystemExit):
        configure.run(opts(), layout, ops, now=NOW)
    assert "install" not in ops.kinds() and "secure-root" not in ops.kinds()


def test_ca_imported_only_when_it_matches_the_recorded_thumbprint(layout):
    configure.run(opts(), layout, FakeOps(), now=NOW)
    _add_user(layout)  # not fresh any more
    layout.ca_thumbprint_file.write_text("B" * 40 + "\n")  # tampered
    ops = FakeOps()
    configure.run(opts(), layout, ops, now=NOW)
    assert "ca-add" not in ops.kinds()


def test_reparse_point_anywhere_in_the_tree_is_refused(layout, monkeypatch):
    monkeypatch.setattr(configure, "_is_reparse_point", lambda p: Path(p).name == "Server")
    with pytest.raises(SystemExit):
        configure.run(opts(), layout, FakeOps(), now=NOW)


@pytest.mark.parametrize(
    "bad",
    [
        {"server_name": "bad name"},
        {"server_name": "evil.test/x"},
        {"server_name": "a" * 64 + ".test"},
        {"database_url": 'postgresql://u:p"@h/db'},
        {"cert_file": r'C:\c"x', "key_file": r"C:\k"},
    ],
)
def test_bad_property_values_fail_before_any_change(layout, bad):
    ops = FakeOps()
    with pytest.raises(SystemExit):
        configure.run(opts(**bad), layout, ops, now=NOW)
    assert "install" not in ops.kinds()


def test_repair_keeps_custom_ports_and_console_scope(layout):
    configure.run(opts(portal_port=8080, console_scope="any"), layout, FakeOps(), now=NOW)
    ops = FakeOps()
    configure.run(opts(), layout, ops, now=NOW)  # repair: MSI passes the defaults
    fw = {c[1:] for c in ops.calls if c[0] == "fw"}
    assert ("UDCS Portal (TCP 8080)", 8080, "any") in fw
    assert ("UDCS Console (TCP 8444)", 8444, "any") in fw


def test_main_writes_its_output_and_failure_reason_to_configure_log(layout, monkeypatch):
    # Configure runs silently under the MSI: this log is the only place a failure shows.
    def boom(opts, lay, ops, *, now):
        configure.say("checking ports")
        configure.fail("Port 443 is in use by httpd.exe (PID 7).")

    monkeypatch.setattr(configure, "run", boom)
    monkeypatch.setattr(configure.Layout, "default", classmethod(lambda cls: layout))
    with pytest.raises(SystemExit):
        configure.main(["--server-name", "udcs.test"])
    text = (layout.logs / "configure.log").read_text(encoding="utf-8")
    assert "checking ports" in text
    assert "Port 443 is in use by httpd.exe (PID 7)." in text
