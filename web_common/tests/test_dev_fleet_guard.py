"""The dev fleet must refuse non-loopback controllers and a missing dev database."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

_PATH = Path(__file__).resolve().parents[2] / "tools" / "web" / "dev_fleet.py"
_spec = importlib.util.spec_from_file_location("dev_fleet", _PATH)
dev_fleet = importlib.util.module_from_spec(_spec)
sys.modules["dev_fleet"] = dev_fleet  # dataclasses resolve annotations via sys.modules
_spec.loader.exec_module(dev_fleet)


@pytest.fixture
def db(tmp_path: Path) -> Path:
    path = tmp_path / "udcs.db"
    path.write_bytes(b"")
    return path


@pytest.mark.parametrize(
    "url", ["http://127.0.0.1:8443", "http://localhost:8443", "http://[::1]:8443"]
)
def test_loopback_with_db_is_allowed(url: str, db: Path) -> None:
    dev_fleet.check_guard(url, db)


@pytest.mark.parametrize(
    "url", ["https://udcs.example.edu", "http://10.0.0.5:8443", "http://127.0.0.1.evil.test"]
)
def test_non_loopback_is_refused(url: str, db: Path) -> None:
    with pytest.raises(SystemExit, match="not loopback"):
        dev_fleet.check_guard(url, db)


def test_missing_dev_database_is_refused(tmp_path: Path) -> None:
    with pytest.raises(SystemExit, match="not found"):
        dev_fleet.check_guard("http://127.0.0.1:8443", tmp_path / "nope.db")
