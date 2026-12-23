"""M6c gang settings in agent.toml: private ranges only, and malformed values fail closed
(no gang networking) without stopping the agent or falling back to defaults."""

from __future__ import annotations

import types

import pytest

from udcs_agent import gang_network
from udcs_agent.app import AgentApp
from udcs_agent.config import ConfigError, load_config, save_config


def write(tmp_path, extra=""):
    (tmp_path / "agent.toml").write_text(
        'controller_url = "https://udcs.example.edu"\n' + extra, encoding="utf-8"
    )
    return load_config(tmp_path)


def test_no_gang_settings_means_derive_from_the_nodes_interfaces(tmp_path):
    config = write(tmp_path)
    assert config.gang_peer_networks is None and config.gang_config_error is None
    assert config.gang_port_range == "29500-29599"


def test_an_explicit_private_list_is_kept_and_round_trips(tmp_path):
    config = write(tmp_path, 'gang_peer_networks = ["10.1.0.0/16", "fd00::/8"]\n')
    assert config.gang_peer_networks == ("10.1.0.0/16", "fd00::/8")
    save_config(tmp_path, config)
    assert load_config(tmp_path).gang_peer_networks == config.gang_peer_networks


@pytest.mark.parametrize(
    "line",
    [
        "gang_peer_networks = 5",
        "gang_peer_networks = true",
        'gang_peer_networks = "10.0.0.0/8"',
        "gang_peer_networks = []",
        "gang_peer_networks = [1, 2]",
        'gang_peer_networks = ["8.8.8.0/24"]',
        'gang_peer_networks = ["0.0.0.0/0"]',
        'gang_peer_networks = ["10.0.0.0/8", "100.64.0.0/10"]',
        'gang_peer_networks = ["10.0.0.1/8"]',
        'gang_peer_networks = ["nonsense"]',
        "gang_peer_networks = { a = 1 }",
        'gang_port_range = "70000-80000"',
        'gang_port_range = "29500"',
        'gang_port_range = "1-2-3"',
        "gang_port_range = 29500",
        "gang_port_range = [1, 2]",
        'gang_port_range = "a-b"',
    ],
)
def test_malformed_gang_settings_load_without_crashing_and_are_flagged(tmp_path, line):
    config = write(tmp_path, line + "\n")
    assert config.gang_config_error
    assert config.gang_peer_networks is None


def app_with(tmp_path, monkeypatch, extra=None):
    monkeypatch.setattr(gang_network, "GANG_NETWORK_ENABLED", True)
    monkeypatch.setattr("udcs_agent.jobs.running_as_local_system", lambda: True)
    started = []
    monkeypatch.setattr(gang_network.GangNetwork, "startup_sweep", lambda self: started.append(1))
    monkeypatch.setattr(gang_network.GangNetwork, "start", lambda self: started.append(2))
    if extra is not None:
        write(tmp_path, extra)
    return AgentApp(tmp_path), started


ISOLATION = types.SimpleNamespace(scope="a1b2c3d4")


def test_a_valid_config_builds_the_network_and_starts_its_worker(tmp_path, monkeypatch):
    app, started = app_with(tmp_path, monkeypatch, 'gang_peer_networks = ["10.0.0.0/8"]\n')
    assert app._gang_network(ISOLATION) is not None and started == [1, 2]


def test_no_list_in_the_config_is_the_derived_policy(tmp_path, monkeypatch):
    app, _ = app_with(tmp_path, monkeypatch, "")
    network = app._gang_network(ISOLATION)
    assert network is not None and network._explicit is None


@pytest.mark.parametrize(
    "line",
    ["gang_peer_networks = 5", 'gang_port_range = "nope"', 'gang_peer_networks = ["1.0.0.0/8"]'],
)
def test_malformed_gang_config_means_no_gang_networking_not_defaults(tmp_path, monkeypatch, line):
    app, started = app_with(tmp_path, monkeypatch, line + "\n")
    assert app._gang_network(ISOLATION) is None and started == []


def test_an_agent_without_a_config_offers_no_gang_networking(tmp_path, monkeypatch):
    app, started = app_with(tmp_path, monkeypatch)
    with pytest.raises(ConfigError):
        load_config(tmp_path)
    assert app._gang_network(ISOLATION) is None and started == []


def test_the_constant_off_means_no_network_object(tmp_path, monkeypatch):
    app, started = app_with(tmp_path, monkeypatch, "")
    monkeypatch.setattr(gang_network, "GANG_NETWORK_ENABLED", False)
    assert app._gang_network(ISOLATION) is None and started == []
