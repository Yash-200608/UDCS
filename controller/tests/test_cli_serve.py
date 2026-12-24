"""`udcs-controller serve`: the exact uvicorn configuration.

uvicorn's ProxyHeadersMiddleware is on by default and trusts X-Forwarded-For from
127.0.0.1/::1 (or $FORWARDED_ALLOW_IPS). It rewrites scope["client"] before the app runs,
so it would bypass UDCS_TRUSTED_PROXIES: client_ip() would treat a forged header as the
TCP peer. The controller must run with it off.
"""

from __future__ import annotations

import logging
from collections.abc import Iterator

import pytest
import uvicorn
from uvicorn.middleware.proxy_headers import ProxyHeadersMiddleware

from udcs_controller import cli


@pytest.fixture
def runs(monkeypatch, tmp_path) -> Iterator[list[tuple[object, dict]]]:
    root = logging.getLogger()
    saved = (root.handlers[:], root.level)  # cmd_serve configures process-wide logging
    calls: list[tuple[object, dict]] = []
    monkeypatch.setattr(uvicorn, "run", lambda app, **kw: calls.append((app, kw)))
    monkeypatch.setenv("UDCS_DATABASE_URL", f"sqlite:///{(tmp_path / 'c.db').as_posix()}")
    monkeypatch.setenv("UDCS_BLOB_DIR", str(tmp_path / "blobs"))
    monkeypatch.setenv("UDCS_LOG_JSON", "false")
    yield calls
    root.handlers[:], level = saved
    root.setLevel(level)


def test_serve_disables_uvicorn_proxy_headers(runs):
    assert cli.main(["serve"]) == 0
    [(_app, kwargs)] = runs
    assert kwargs["proxy_headers"] is False
    assert kwargs["forwarded_allow_ips"] == []  # no host trusted, should it ever be enabled
    assert kwargs["server_header"] is False
    assert kwargs["access_log"] is False


def test_serve_config_has_no_proxy_middleware_even_with_forwarded_allow_ips(runs, monkeypatch):
    # The environment variable uvicorn reads must not switch header trust back on.
    monkeypatch.setenv("FORWARDED_ALLOW_IPS", "*")
    assert cli.main(["serve"]) == 0
    [(app, kwargs)] = runs
    config = uvicorn.Config(app, **kwargs)
    config.load()
    assert not isinstance(config.loaded_app, ProxyHeadersMiddleware)


def test_serve_limits_connections(runs, monkeypatch):
    monkeypatch.setenv("UDCS_MAX_CONNECTIONS", "321")
    assert cli.main(["serve"]) == 0
    [(_app, kwargs)] = runs
    assert kwargs["limit_concurrency"] == 321
    assert kwargs["http"].header_timeout == 10  # uvicorn has none of its own
