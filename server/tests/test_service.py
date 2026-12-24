from __future__ import annotations

import os

import pytest
from udcs_server import envfile
from udcs_server import service as svc
from udcs_server.paths import Layout
from udcs_server.tls import generate


@pytest.fixture
def layout(tmp_path) -> Layout:
    return Layout(program=tmp_path / "prog", data=tmp_path / "data")


def test_services_map_to_env_files():
    assert set(svc.SERVICES) == {"UDCSController", "UDCSPortal", "UDCSConsole"}
    assert svc.SERVICES["UDCSController"].env == "controller"
    assert svc.SERVICES["UDCSPortal"].env == "portal"
    assert svc.SERVICES["UDCSConsole"].env == "console"


def test_load_env_sets_environment(tmp_path, monkeypatch):
    path = tmp_path / "x.env"
    envfile.merge_write(path, {"UDCS_TEST_ONLY_VALUE": "42"}, keep_existing=False)
    monkeypatch.delenv("UDCS_TEST_ONLY_VALUE", raising=False)
    svc.load_env(path)
    assert os.environ["UDCS_TEST_ONLY_VALUE"] == "42"
    monkeypatch.delenv("UDCS_TEST_ONLY_VALUE")


def _env(layout, monkeypatch, tmp_path):
    from datetime import UTC, datetime

    t = generate(layout.tls, server_name="srv.test", now=datetime.now(UTC))
    monkeypatch.setenv("UDCS_DATABASE_URL", f"sqlite:///{(tmp_path / 'u.db').as_posix()}")
    monkeypatch.setenv("UDCS_BLOB_DIR", str(tmp_path / "blobs"))
    monkeypatch.setenv("UDCS_SERVER_HOST", "0.0.0.0")  # noqa: S104
    monkeypatch.setenv("UDCS_SERVER_PORT", "8443")
    monkeypatch.setenv("UDCS_SERVER_SSL_CERTFILE", str(t.cert))
    monkeypatch.setenv("UDCS_SERVER_SSL_KEYFILE", str(t.key))
    return t


def test_controller_runner_uses_tls_and_no_proxy_headers(layout, monkeypatch, tmp_path):
    t = _env(layout, monkeypatch, tmp_path)
    server = svc.build_server("UDCSController")
    cfg = server.config
    assert cfg.port == 8443 and cfg.host == "0.0.0.0"  # noqa: S104
    assert cfg.ssl_certfile == str(t.cert) and cfg.ssl_keyfile == str(t.key)
    assert cfg.proxy_headers is False
    assert cfg.server_header is False


def test_the_installed_controller_limits_connections(layout, monkeypatch, tmp_path):
    _env(layout, monkeypatch, tmp_path)
    cfg = svc.build_server("UDCSController").config
    assert cfg.limit_concurrency == 1000
    assert cfg.http.header_timeout == 10


def test_controller_refuses_without_tls(monkeypatch, tmp_path):
    monkeypatch.setenv("UDCS_DATABASE_URL", f"sqlite:///{(tmp_path / 'u.db').as_posix()}")
    monkeypatch.setenv("UDCS_SERVER_HOST", "0.0.0.0")  # noqa: S104
    monkeypatch.delenv("UDCS_SERVER_SSL_CERTFILE", raising=False)
    monkeypatch.delenv("UDCS_SERVER_SSL_KEYFILE", raising=False)
    with pytest.raises(svc.ServiceConfigError):
        svc.build_server("UDCSController")


def test_portal_runner_uses_web_settings(layout, monkeypatch, tmp_path):
    t = _env(layout, monkeypatch, tmp_path)
    monkeypatch.setenv("UDCS_PORTAL_CONTROLLER_URL", "https://localhost:8443")
    monkeypatch.setenv("UDCS_PORTAL_PUBLIC_ORIGIN", "https://srv.test")
    monkeypatch.setenv("UDCS_PORTAL_HOST", "0.0.0.0")  # noqa: S104
    monkeypatch.setenv("UDCS_PORTAL_PORT", "443")
    monkeypatch.setenv("UDCS_PORTAL_SSL_CERTFILE", str(t.cert))
    monkeypatch.setenv("UDCS_PORTAL_SSL_KEYFILE", str(t.key))
    monkeypatch.setenv("UDCS_PORTAL_CA_BUNDLE", str(t.ca_pem))
    monkeypatch.setenv("UDCS_PORTAL_TMP_DIR", str(tmp_path / "ptmp"))
    server = svc.build_server("UDCSPortal")
    assert server.config.port == 443 and server.config.proxy_headers is False


def test_portal_refuses_bad_bind(monkeypatch, tmp_path):
    monkeypatch.setenv("UDCS_PORTAL_CONTROLLER_URL", "https://localhost:8443")
    monkeypatch.setenv("UDCS_PORTAL_HOST", "0.0.0.0")  # noqa: S104
    monkeypatch.delenv("UDCS_PORTAL_SSL_CERTFILE", raising=False)
    monkeypatch.delenv("UDCS_PORTAL_SSL_KEYFILE", raising=False)
    monkeypatch.delenv("UDCS_PORTAL_PUBLIC_ORIGIN", raising=False)
    with pytest.raises(svc.ServiceConfigError):
        svc.build_server("UDCSPortal")
