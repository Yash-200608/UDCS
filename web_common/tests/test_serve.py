"""serve(): bind rules and the exact uvicorn configuration."""

from __future__ import annotations

import logging
from collections.abc import Iterator

import pytest
import uvicorn
from pydantic_settings import SettingsConfigDict

from udcs_web_common.serve import serve
from udcs_web_common.settings import WebSettings


class DemoSettings(WebSettings):
    model_config = SettingsConfigDict(env_prefix="UDCS_DEMOWEB_", extra="ignore")

    port: int = 8699
    cookie_name: str = "__Host-udcs_demo"


@pytest.fixture
def runs(monkeypatch, tmp_path) -> Iterator[list[tuple[object, dict]]]:
    root = logging.getLogger()
    saved = (root.handlers[:], root.level)  # serve() configures process-wide logging
    calls: list[tuple[object, dict]] = []
    monkeypatch.setattr(uvicorn, "run", lambda app, **kw: calls.append((app, kw)))
    monkeypatch.setenv("UDCS_DEMOWEB_CONTROLLER_URL", "https://controller.test")
    monkeypatch.setenv("UDCS_DEMOWEB_TMP_DIR", str(tmp_path / "tmp"))
    monkeypatch.setenv("UDCS_DEMOWEB_LOG_JSON", "false")
    yield calls
    root.handlers[:], level = saved
    root.setLevel(level)


def factory(built: list[WebSettings]):
    def _factory(settings: WebSettings) -> object:
        built.append(settings)
        return "the-app"

    return _factory


def tls_files(tmp_path):
    cert, key = tmp_path / "cert.pem", tmp_path / "key.pem"
    cert.write_text("cert")
    key.write_text("key")
    return str(cert), str(key)


def test_serve_refuses_public_host_without_tls(runs, capsys):
    built: list[WebSettings] = []
    code = serve(
        ["--host", "0.0.0.0"],  # noqa: S104 (the refusal is what is tested)
        prog="udcs-demo",
        settings_cls=DemoSettings,
        app_factory=factory(built),
    )
    assert code == 2
    assert runs == [] and built == []
    err = capsys.readouterr().err
    assert "udcs-demo" in err and "TLS" in err


def test_serve_refuses_one_tls_file_only(runs, tmp_path, monkeypatch, capsys):
    cert, _ = tls_files(tmp_path)
    monkeypatch.setenv("UDCS_DEMOWEB_PUBLIC_ORIGIN", "https://portal.test")
    code = serve(
        ["--host", "10.0.0.5", "--ssl-certfile", cert],
        prog="udcs-demo",
        settings_cls=DemoSettings,
        app_factory=factory([]),
    )
    assert code == 2 and runs == []
    assert "TLS" in capsys.readouterr().err


def test_serve_refuses_public_host_without_public_origin(runs, tmp_path, capsys):
    cert, key = tls_files(tmp_path)
    code = serve(
        ["--host", "10.0.0.5", "--ssl-certfile", cert, "--ssl-keyfile", key],
        prog="udcs-demo",
        settings_cls=DemoSettings,
        app_factory=factory([]),
    )
    assert code == 2 and runs == []
    assert "public_origin" in capsys.readouterr().err.lower()


def test_serve_refuses_missing_tls_files(runs, tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("UDCS_DEMOWEB_PUBLIC_ORIGIN", "https://portal.test")
    code = serve(
        [
            "--host",
            "10.0.0.5",
            "--ssl-certfile",
            str(tmp_path / "missing.pem"),
            "--ssl-keyfile",
            str(tmp_path / "missing.key"),
        ],
        prog="udcs-demo",
        settings_cls=DemoSettings,
        app_factory=factory([]),
    )
    assert code == 2 and runs == []


def test_serve_reports_invalid_settings_without_starting(runs, monkeypatch, capsys):
    monkeypatch.delenv("UDCS_DEMOWEB_CONTROLLER_URL")
    code = serve([], prog="udcs-demo", settings_cls=DemoSettings, app_factory=factory([]))
    assert code == 2 and runs == []
    assert "controller_url" in capsys.readouterr().err


def test_serve_loopback_runs_uvicorn_with_one_worker(runs):
    built: list[WebSettings] = []
    code = serve([], prog="udcs-demo", settings_cls=DemoSettings, app_factory=factory(built))
    assert code == 0
    assert len(built) == 1 and built[0].port == 8699 and built[0].host == "127.0.0.1"
    ((app, kwargs),) = runs
    assert app == "the-app"
    assert kwargs == {
        "host": "127.0.0.1",
        "port": 8699,
        "ssl_certfile": None,
        "ssl_keyfile": None,
        "workers": 1,
        "server_header": False,
        "proxy_headers": False,
        "log_config": None,
        "access_log": False,
    }


def test_serve_public_host_with_tls(runs, tmp_path, monkeypatch):
    cert, key = tls_files(tmp_path)
    monkeypatch.setenv("UDCS_DEMOWEB_PUBLIC_ORIGIN", "https://portal.test")
    code = serve(
        ["--host", "10.0.0.5", "--port", "9443", "--ssl-certfile", cert, "--ssl-keyfile", key],
        prog="udcs-demo",
        settings_cls=DemoSettings,
        app_factory=factory([]),
    )
    assert code == 0
    ((_, kwargs),) = runs
    assert kwargs["host"] == "10.0.0.5" and kwargs["port"] == 9443
    assert kwargs["ssl_certfile"] == cert and kwargs["ssl_keyfile"] == key
    assert kwargs["workers"] == 1


def test_serve_bad_arguments_return_2(runs):
    code = serve(
        ["--port", "x"], prog="udcs-demo", settings_cls=DemoSettings, app_factory=factory([])
    )
    assert code == 2 and runs == []


def test_serve_refuses_public_host_with_http_public_origin(runs, tmp_path, monkeypatch, capsys):
    """Finding I4: the cookies are Secure, so a non-loopback bind behind an http://
    public origin could never hold a session, and Origin checks would compare against
    the wrong scheme."""
    cert, key = tls_files(tmp_path)
    monkeypatch.setenv("UDCS_DEMOWEB_PUBLIC_ORIGIN", "http://portal.test")
    code = serve(
        ["--host", "10.0.0.5", "--ssl-certfile", cert, "--ssl-keyfile", key],
        prog="udcs-demo",
        settings_cls=DemoSettings,
        app_factory=factory([]),
    )
    assert code == 2 and runs == []
    assert "https://" in capsys.readouterr().err
