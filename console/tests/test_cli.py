from __future__ import annotations

from fastapi import FastAPI

from udcs_console import cli
from udcs_web_common import serve as serve_module


def _spy(monkeypatch):
    calls: list[dict] = []

    def fake_run(app, **kwargs):
        calls.append({"app": app, **kwargs})

    monkeypatch.setattr(serve_module.uvicorn, "run", fake_run)
    return calls


def test_main_without_controller_url_is_a_configuration_error(monkeypatch, capsys):
    monkeypatch.delenv("UDCS_CONSOLE_CONTROLLER_URL", raising=False)
    calls = _spy(monkeypatch)
    assert cli.main([]) == 2
    assert "controller_url" in capsys.readouterr().err
    assert calls == []


def test_main_refuses_a_public_bind_without_tls_and_never_starts_uvicorn(monkeypatch, capsys):
    monkeypatch.setenv("UDCS_CONSOLE_CONTROLLER_URL", "https://controller.test")
    calls = _spy(monkeypatch)
    assert cli.main(["--host", "0.0.0.0"]) == 2  # noqa: S104 (the refusal is the test)
    assert "without TLS" in capsys.readouterr().err
    assert calls == []


def test_main_serves_the_console_on_8602_with_one_worker(monkeypatch):
    monkeypatch.setenv("UDCS_CONSOLE_CONTROLLER_URL", "https://controller.test")
    calls = _spy(monkeypatch)
    assert cli.main([]) == 0
    assert len(calls) == 1
    call = calls[0]
    assert isinstance(call["app"], FastAPI)
    assert (call["host"], call["port"], call["workers"]) == ("127.0.0.1", 8602, 1)
