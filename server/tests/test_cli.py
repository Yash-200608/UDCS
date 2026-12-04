from __future__ import annotations

from datetime import UTC, datetime

from udcs_server import cli
from udcs_server.paths import Layout
from udcs_server.tls import generate


def _fake_ops_class():
    """FakeOps lives in test_configure.py (importlib mode has no sibling imports)."""
    import importlib.util
    from pathlib import Path

    path = Path(__file__).with_name("test_configure.py")
    spec = importlib.util.spec_from_file_location("server_test_configure", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.FakeOps


FakeOps = _fake_ops_class()


def test_renew_tls_replaces_root_entry_and_restarts(tmp_path, capsys):
    layout = Layout(program=tmp_path / "p", data=tmp_path / "d")
    old = generate(layout.tls, server_name="srv.test", now=datetime.now(UTC))
    layout.config.mkdir(parents=True)
    layout.ca_thumbprint_file.write_text(old.ca_thumbprint_sha1 + "\n")
    ops = FakeOps()
    assert cli.renew_tls(layout, ops, server_name="srv.test", now=datetime.now(UTC)) == 0
    new = layout.ca_thumbprint_file.read_text().strip()
    assert new != old.ca_thumbprint_sha1
    assert ("ca-del", old.ca_thumbprint_sha1) in ops.calls
    assert ("ca-add", "ca.pem") in ops.calls
    assert [c[1] for c in ops.calls if c[0] == "start"] == [
        "UDCSController",
        "UDCSPortal",
        "UDCSConsole",
    ]
    assert "Lab PCs need the new ca.pem" in capsys.readouterr().out


def test_renew_tls_refuses_supplied_certificate(tmp_path, capsys):
    layout = Layout(program=tmp_path / "p", data=tmp_path / "d")
    layout.tls.mkdir(parents=True)
    (layout.tls / "server.pem").write_text("x")
    assert cli.renew_tls(layout, FakeOps(), server_name="srv.test", now=datetime.now(UTC)) == 2
    assert "supplied certificate" in capsys.readouterr().err
