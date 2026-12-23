"""Trusted proxy (W1 Task 1): `client_ip()` honours X-Forwarded-For only from a trusted peer.

`client_ip()` feeds the login limiter key, the enrollment limiter key, audit `client_ip`,
session/node `client_ip` and the access log. A spoofed X-Forwarded-For from a peer that
is not in `UDCS_TRUSTED_PROXIES` must change none of them.
"""

from __future__ import annotations

import ipaddress
import logging
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy import select
from starlette.requests import Request

from udcs_controller.audit.models import AuditEvent
from udcs_controller.auth.models import AuthSession
from udcs_controller.config import Settings
from udcs_controller.core.request_context import client_ip
from udcs_shared.agent_api import PROTOCOL_VERSION

API = "/api/v1"
PASSWORD = "correct-horse-battery"  # conftest's make_user default
BFF = "10.0.0.5"  # the trusted hop (e.g. the portal/console BFF host)
TRUSTED = ["10.0.0.0/8", "fd00::/48"]  # /8 is the widest IPv4 accepted
ATTACKER = "203.0.113.66"
VICTIM = "198.51.100.7"
OUTSIDER = "198.51.100.20"  # a peer that is not trusted


# -- helpers -----------------------------------------------------------------------------


def _settings(trusted: list[str] | None = None) -> Settings:
    return Settings(database_url="sqlite://", trusted_proxies=trusted or [])


def _request(peer: str | None, xff: list[str] | None = None, *, trusted=None, extra=()):
    """A bare ASGI request; `xff` is one string per X-Forwarded-For header line."""
    app = SimpleNamespace(state=SimpleNamespace(settings=_settings(trusted)))
    headers = [(b"x-forwarded-for", value.encode("latin-1")) for value in xff or []]
    headers += [(name.encode(), value.encode("latin-1")) for name, value in extra]
    scope = {
        "type": "http",
        "method": "GET",
        "path": "/",
        "headers": headers,
        "client": (peer, 40000) if peer is not None else None,
        "app": app,
    }
    return Request(scope)


def _trust(app: FastAPI, networks: list[str]) -> None:
    """Re-validate the app's settings with `trusted_proxies` set (as if from the env)."""
    current = app.state.settings.model_dump()
    app.state.settings = Settings(**{**current, "trusted_proxies": networks})


def _peer_client(app: FastAPI, peer: str) -> TestClient:
    return TestClient(app, client=(peer, 50000))


def _login(http: TestClient, username: str, password: str, xff: str | None = None):
    headers = {"X-Forwarded-For": xff} if xff is not None else {}
    return http.post(
        f"{API}/auth/login", json={"username": username, "password": password}, headers=headers
    )


def _audit_ips(app: FastAPI, action: str) -> list[str | None]:
    with app.state.sessionmaker() as db:
        rows = db.scalars(select(AuditEvent).where(AuditEvent.action == action)).all()
        return [row.client_ip for row in rows]


def _session_ips(app: FastAPI) -> list[str | None]:
    with app.state.sessionmaker() as db:
        return [row.client_ip for row in db.scalars(select(AuthSession)).all()]


# -- configuration -----------------------------------------------------------------------


def test_default_settings_behave_as_before():
    assert _settings().trusted_proxies == []
    # Without trusted networks the result is exactly request.client.host: not parsed,
    # not normalised, X-Forwarded-For and Forwarded ignored.
    for peer in ["testclient", "10.0.0.5", "::ffff:10.0.0.5", "2001:DB8::1"]:
        request = _request(peer, [ATTACKER], extra=[("forwarded", f"for={ATTACKER}")])
        assert client_ip(request) == peer
    assert client_ip(_request(None, [ATTACKER])) is None


def test_default_app_ignores_xff_end_to_end(app, make_user):
    make_user("ada")
    http = _peer_client(app, OUTSIDER)
    assert _login(http, "ada", PASSWORD, xff=ATTACKER).status_code == 200
    assert _audit_ips(app, "auth.login_succeeded") == [OUTSIDER]
    assert _session_ips(app) == [OUTSIDER]


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("", []),
        ("   ", []),
        ("[]", []),
        ("10.0.0.5", ["10.0.0.5/32"]),
        ("10.0.0.5, 192.168.1.0/24", ["10.0.0.5/32", "192.168.1.0/24"]),
        ("2001:db8::1,fd00::/32", ["2001:db8::1/128", "fd00::/32"]),  # /32: widest IPv6
        ('["10.0.0.0/8", "2001:db8::1"]', ["10.0.0.0/8", "2001:db8::1/128"]),
    ],
)
def test_env_accepts_json_list_or_comma_separated(monkeypatch, raw, expected):
    monkeypatch.setenv("UDCS_TRUSTED_PROXIES", raw)
    settings = Settings(database_url="sqlite://")
    assert settings.trusted_proxies == [ipaddress.ip_network(n) for n in expected]


@pytest.mark.parametrize(
    "raw",
    [
        "not-an-ip",
        "10.0.0.0/33",
        "10.0.0.1/8",  # host bits set: almost certainly a typo
        "0.0.0.0/0",  # trusting everyone == trusting a spoofed header from anyone
        "::/0",
        "10.0.0.0/7",  # wider than /8 (IPv4) or /32 (IPv6): refused outright
        "0.0.0.0/1",
        "128.0.0.0/1",
        "10.0.0.5,8.0.0.0/5",
        "::/1",
        "2000::/3",
        "fd00::/8",
        "2001:db8::/31",
        "10.0.0.5,,10.0.0.6",  # empty entry
        "10.0.0.5,",
        "fe80::1%eth0",  # zone ids mean nothing for a remote peer
        "::ffff:10.0.0.0/104",  # write the IPv4 form; peers are normalised to IPv4
        "10.0.0.5:8080",
        '["10.0.0.5", 5]',
        '{"a": "10.0.0.5"}',
        '["10.0.0.5"',
    ],
)
def test_env_rejects_bad_entries_with_a_clear_message(monkeypatch, raw):
    monkeypatch.setenv("UDCS_TRUSTED_PROXIES", raw)
    with pytest.raises(ValidationError) as excinfo:
        Settings(database_url="sqlite://")
    errors = excinfo.value.errors()
    assert [e["loc"] for e in errors] == [("trusted_proxies",)]
    assert "UDCS_TRUSTED_PROXIES" in errors[0]["msg"]


@pytest.mark.parametrize(
    ("raw", "widest"),
    [("10.0.0.0/7", "/8"), ("0.0.0.0/1", "/8"), ("fd00::/8", "/32"), ("2001:db8::/31", "/32")],
)
def test_too_wide_entries_name_the_limit(monkeypatch, raw, widest):
    monkeypatch.setenv("UDCS_TRUSTED_PROXIES", raw)
    with pytest.raises(ValidationError) as excinfo:
        Settings(database_url="sqlite://")
    message = excinfo.value.errors()[0]["msg"]
    assert repr(raw) in message and f"wider than {widest}" in message


def _startup_records(caplog, trusted: list[str]) -> list[logging.LogRecord]:
    from udcs_controller.main import create_app

    caplog.set_level(logging.INFO, logger="udcs_controller.config")
    create_app(Settings(database_url="sqlite://", trusted_proxies=trusted)).state.engine.dispose()
    return [r for r in caplog.records if r.name == "udcs_controller.config"]


def test_startup_logs_the_parsed_list_and_warns_about_wide_networks(caplog):
    records = _startup_records(
        caplog, ["10.0.0.5", "10.20.0.0/16", "192.168.1.0/24", "fd00::/48", "2001:db8::/64"]
    )
    [info] = [r for r in records if r.levelno == logging.INFO]
    assert "10.0.0.5/32, 10.20.0.0/16, 192.168.1.0/24, fd00::/48, 2001:db8::/64" in (
        info.getMessage()
    )
    warned = sorted(r.getMessage() for r in records if r.levelno == logging.WARNING)
    assert len(warned) == 2  # /16 (IPv4 wider than /24) and /48 (IPv6 wider than /64)
    assert "10.20.0.0/16" in warned[0] and "/24" in warned[0]
    assert "fd00::/48" in warned[1] and "/64" in warned[1]


def test_startup_logs_that_nothing_is_trusted_by_default(caplog):
    records = _startup_records(caplog, [])
    assert [r.levelno for r in records] == [logging.INFO]
    assert "X-Forwarded-For is ignored" in records[0].getMessage()


def test_bad_entry_stops_the_cli_with_the_variable_name(monkeypatch):
    from udcs_controller import cli

    monkeypatch.setenv("UDCS_DATABASE_URL", "sqlite://")
    monkeypatch.setenv("UDCS_TRUSTED_PROXIES", "10.0.0.5,bogus")
    with pytest.raises(SystemExit) as excinfo:
        cli._settings()
    message = str(excinfo.value.code)
    assert "UDCS_TRUSTED_PROXIES" in message
    assert "'bogus'" in message


def test_python_list_of_networks_is_accepted():
    settings = Settings(
        database_url="sqlite://", trusted_proxies=[ipaddress.ip_network("10.0.0.0/8"), "::1"]
    )
    assert settings.trusted_proxies == [
        ipaddress.ip_network("10.0.0.0/8"),
        ipaddress.ip_network("::1/128"),
    ]


# -- client_ip() -------------------------------------------------------------------------


@pytest.mark.parametrize("trusted", [[], TRUSTED], ids=["no-trust", "peer-not-trusted"])
@pytest.mark.parametrize("peer", [OUTSIDER, "2001:db8::99", "testclient"])
def test_untrusted_peer_xff_is_ignored_unit(trusted, peer):
    for xff in ([ATTACKER], [f"{ATTACKER}, {BFF}"], ["garbage"], [VICTIM, ATTACKER]):
        assert client_ip(_request(peer, xff, trusted=trusted)) == peer


@pytest.mark.parametrize(
    ("xff", "expected"),
    [
        # a single hop added by the BFF
        ([ATTACKER], ATTACKER),
        # a chain: the rightmost untrusted entry wins, client-supplied left entries lose
        ([f"{VICTIM}, {ATTACKER}"], ATTACKER),
        ([f"1.1.1.1, 8.8.8.8, {ATTACKER}"], ATTACKER),
        # a trusted proxy chain is skipped
        ([f"{ATTACKER}, 10.0.0.9, 10.1.2.3"], ATTACKER),
        ([f"{ATTACKER}, fd00::7"], ATTACKER),
        # several header lines are one list, in order
        ([VICTIM, ATTACKER], ATTACKER),
        ([ATTACKER, "10.0.0.9"], ATTACKER),
        # IPv6, normalised to compressed lower case
        (["2001:db8::1"], "2001:db8::1"),
        (["2001:DB8:0:0:0:0:0:1"], "2001:db8::1"),
        # IPv4-mapped IPv6 is the IPv4 address (both for the result and for trust)
        ([f"::ffff:{ATTACKER}"], ATTACKER),
        ([f"{ATTACKER}, ::ffff:10.0.0.9"], ATTACKER),
        # optional whitespace around entries
        ([f"  {ATTACKER}\t"], ATTACKER),
        ([f"{VICTIM},{ATTACKER}"], ATTACKER),
        # malformed entries left of the chosen one are never examined
        ([f"garbage, {ATTACKER}"], ATTACKER),
        # every entry trusted, or nothing to read: the peer
        (["10.0.0.9, 10.1.2.3"], BFF),
        ([], BFF),
        # a malformed entry encountered on the walk: the peer
        ([""], BFF),
        ([" "], BFF),
        ([f"{ATTACKER},"], BFF),
        ([f"{ATTACKER}, , 10.0.0.9"], BFF),
        ([f"{ATTACKER}, garbage"], BFF),
        ([f"{ATTACKER}, garbage, 10.0.0.9"], BFF),
        ([ATTACKER, ""], BFF),
        (["unknown"], BFF),
        ([f"{ATTACKER}:5678"], BFF),  # ports are not part of X-Forwarded-For
        (["[2001:db8::1]"], BFF),
        (["[2001:db8::1]:443"], BFF),
        (["fe80::1%eth0"], BFF),
        (["203.000.113.66"], BFF),  # leading zeros are ambiguous (octal)
        (["0x7f.1"], BFF),
        (["2130706433"], BFF),
        (["203.0.113.66/32"], BFF),
        (["203.0.113.²"], BFF),  # a Latin-1 non-ASCII "digit" (superscript two)
    ],
)
def test_trusted_peer_uses_rightmost_untrusted_hop(xff, expected):
    assert client_ip(_request(BFF, xff, trusted=TRUSTED)) == expected


@pytest.mark.parametrize("peer", ["fd00::5", "::ffff:10.0.0.5"])
def test_trusted_peer_may_be_ipv6_or_ipv4_mapped(peer):
    assert client_ip(_request(peer, [ATTACKER], trusted=TRUSTED)) == ATTACKER
    # fallback returns the peer exactly as the socket reported it, like the default path
    assert client_ip(_request(peer, ["garbage"], trusted=TRUSTED)) == peer


def test_forwarded_header_is_ignored():
    """RFC 7239 `Forwarded` is deliberately not read: the BFF sends X-Forwarded-For, and
    honouring two headers would let a client pick whichever one the proxy didn't set."""
    request = _request(BFF, None, trusted=TRUSTED, extra=[("forwarded", f"for={ATTACKER}")])
    assert client_ip(request) == BFF


def test_non_ip_peer_is_never_trusted():
    assert client_ip(_request("testclient", [ATTACKER], trusted=TRUSTED)) == "testclient"
    assert client_ip(_request(None, [ATTACKER], trusted=TRUSTED)) is None


# -- end to end: limiter keys, audit, sessions, access log -------------------------------


@pytest.mark.parametrize("trusted", [[], TRUSTED], ids=["no-trust", "peer-not-trusted"])
def test_untrusted_peer_xff_is_ignored(app, make_user, settings, trusted):
    """Rotating a spoofed X-Forwarded-For neither escapes the login limiter nor lands in
    the audit trail."""
    _trust(app, trusted)
    make_user("ada")
    http = _peer_client(app, OUTSIDER)
    limit = settings.login_attempts_per_minute
    for i in range(limit):
        assert _login(http, "ada", "wrong-password-x", xff=f"192.0.2.{i}").status_code == 401
    assert _login(http, "ada", PASSWORD, xff="192.0.2.200").status_code == 429
    assert set(_audit_ips(app, "auth.login_failed")) == {OUTSIDER}
    assert _audit_ips(app, "auth.login_rate_limited") == [OUTSIDER]


def test_login_limiter_keys_on_forwarded_ip_when_trusted(app, make_user, settings):
    """Two browser IPs behind one trusted BFF are limited independently."""
    _trust(app, TRUSTED)
    make_user("ada")
    bff = _peer_client(app, BFF)
    for _ in range(settings.login_attempts_per_minute):
        assert _login(bff, "ada", "wrong-password-x", xff=ATTACKER).status_code == 401
    assert _login(bff, "ada", PASSWORD, xff=ATTACKER).status_code == 429
    assert _login(bff, "ada", PASSWORD, xff=VICTIM).status_code == 200
    assert set(_audit_ips(app, "auth.login_failed")) == {ATTACKER}
    assert _audit_ips(app, "auth.login_rate_limited") == [ATTACKER]
    assert _audit_ips(app, "auth.login_succeeded") == [VICTIM]
    assert _session_ips(app) == [VICTIM]


def test_trusted_peer_without_xff_is_keyed_on_itself(app, make_user, settings):
    _trust(app, TRUSTED)
    make_user("ada")
    bff = _peer_client(app, BFF)
    for _ in range(settings.login_attempts_per_minute):
        _login(bff, "ada", "wrong-password-x")
    assert _login(bff, "ada", PASSWORD).status_code == 429
    assert _login(bff, "ada", PASSWORD, xff="garbage").status_code == 429  # falls back
    # one row per refused address per minute, however many attempts are refused
    assert _audit_ips(app, "auth.login_rate_limited") == [BFF]


def _enroll(http: TestClient, inventory: dict, xff: str):
    return http.post(
        f"{API}/agent/enroll",
        json={
            "enrollment_token": "udcs_e_" + "B" * 43,
            "protocol_version": PROTOCOL_VERSION,
            "inventory": inventory,
        },
        headers={"X-Forwarded-For": xff},
    )


def test_enroll_limiter_keys_on_forwarded_ip_only_when_trusted(app, settings, inventory_factory):
    inventory = inventory_factory().model_dump(mode="json")
    limit = settings.enroll_attempts_per_minute

    outsider = _peer_client(app, OUTSIDER)
    for i in range(limit):
        assert _enroll(outsider, inventory, xff=f"192.0.2.{i}").status_code == 401
    assert _enroll(outsider, inventory, xff="192.0.2.200").status_code == 429

    _trust(app, TRUSTED)
    bff = _peer_client(app, BFF)
    for _ in range(limit):
        assert _enroll(bff, inventory, xff=ATTACKER).status_code == 401
    assert _enroll(bff, inventory, xff=ATTACKER).status_code == 429
    assert _enroll(bff, inventory, xff=VICTIM).status_code == 401  # not limited
    ips = _audit_ips(app, "node.enroll_rejected")
    assert ips == [OUTSIDER] * limit + [ATTACKER] * limit + [VICTIM]


def test_access_log_uses_the_same_client_ip(app, caplog):
    caplog.set_level(logging.INFO, logger="udcs.controller.access")
    _trust(app, TRUSTED)
    assert _peer_client(app, BFF).get("/healthz", headers={"X-Forwarded-For": VICTIM}).is_success
    assert _peer_client(app, OUTSIDER).get("/healthz", headers={"X-Forwarded-For": VICTIM})
    records = [r for r in caplog.records if r.name == "udcs.controller.access"]
    assert [r.client_ip for r in records] == [VICTIM, OUTSIDER]
