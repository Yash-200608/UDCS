"""A newer controller may send limits this client does not know yet."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from udcs_client.api import Api


def _api(monkeypatch, reply: dict) -> Api:
    api = Api.__new__(Api)
    monkeypatch.setattr(api, "_json", lambda *a, **k: reply, raising=False)
    return api


def test_unknown_policy_fields_are_ignored(monkeypatch):
    policy = _api(monkeypatch, {"max_files": 5, "a_future_limit": 1}).policy()
    assert policy.max_files == 5


def test_known_policy_fields_are_still_validated(monkeypatch):
    with pytest.raises(ValidationError):
        _api(monkeypatch, {"max_files": 0}).policy()


def test_an_older_controller_has_one_limit_for_every_file(monkeypatch):
    """It refuses a large environment file, so the check must too, not the upload."""
    policy = _api(monkeypatch, {"max_file_bytes": 1000}).policy()
    assert policy.max_environment_file_bytes == 1000
