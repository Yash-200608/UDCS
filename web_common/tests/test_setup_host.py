"""The single exception to the public-origin Host rule: the console's first-run /setup
page for a browser on the server itself."""

from __future__ import annotations

import pytest

from udcs_web_common.security import setup_host_allowed
from udcs_web_common.settings import WebSettings


def _settings(enabled: bool = True) -> WebSettings:
    return WebSettings(
        controller_url="https://controller.test",
        public_origin="https://udcs.campus.test:8444",
        port=8444,
        setup_route_enabled=enabled,
    )


@pytest.mark.parametrize("host", ["localhost:8444", "127.0.0.1:8444", "[::1]:8444"])
@pytest.mark.parametrize("path", ["/setup", "/static/app.123.css"])
def test_loopback_names_allowed_for_setup_and_static(host, path):
    assert setup_host_allowed(path, "127.0.0.1", host, _settings())


@pytest.mark.parametrize(
    "path,peer,host,enabled",
    [
        ("/setup", "127.0.0.1", "localhost:8444", False),  # off by default
        ("/setup", "10.0.0.9", "localhost:8444", True),  # LAN peer
        ("/signin", "127.0.0.1", "localhost:8444", True),  # other route
        ("/", "127.0.0.1", "localhost:8444", True),
        ("/setup", "127.0.0.1", "localhost:443", True),  # wrong port
        ("/setup", "127.0.0.1", "localhost", True),  # no port
        ("/setup", "127.0.0.1", "evil.test:8444", True),  # not loopback
        ("/setup", "127.0.0.1", "localhost:8444@evil.test", True),
        ("/setup", "127.0.0.1", "localhost:8444/x", True),
        ("/setup", None, "localhost:8444", True),
        ("/setup", "127.0.0.1", None, True),
    ],
)
def test_everything_else_refused(path, peer, host, enabled):
    assert not setup_host_allowed(path, peer, host, _settings(enabled))
