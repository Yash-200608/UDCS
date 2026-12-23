"""The dev fleet must refuse non-loopback controllers and a missing dev database."""

from __future__ import annotations

import importlib.util
import random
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


def test_identity_file_round_trip(tmp_path: Path) -> None:
    path = tmp_path / "sub" / "fleet-nodes.json"
    assert dev_fleet.load_identities(path) == {}
    ids = {"SIM-A101-01": {"node_id": "n-1", "credential": "c" * 24}}
    dev_fleet.save_identities(ids, path)
    assert dev_fleet.load_identities(path) == ids

    store = dev_fleet.IdentityStore(path)
    assert store.get("SIM-A101-01") == ids["SIM-A101-01"]
    store.put("SIM-GPU-03", "n-2", "d" * 24)
    store.drop("SIM-A101-01")
    reloaded = dev_fleet.IdentityStore(path)
    assert reloaded.get("SIM-A101-01") is None
    assert reloaded.node_ids() == {"n-2"}


def test_unreadable_identity_file_means_no_saved_nodes(tmp_path: Path) -> None:
    path = tmp_path / "fleet-nodes.json"
    path.write_text("{not json")
    assert dev_fleet.load_identities(path) == {}


GIB = 2**30


def _split(jobs, active=False, gpu=None, seed=1):
    return dev_fleet.usage_split(jobs, active, 16 * GIB, random.Random(seed), gpu)  # noqa: S311


def test_usage_split_idle_node_has_no_udcs_share() -> None:
    s = _split([])
    assert s["cpu"].udcs == 0
    assert s["memory"].udcs == 0
    assert s["cpu"].non_udcs > 0


@pytest.mark.parametrize("kind", ["cpu", "memory", "disk", "gpu"])
def test_usage_split_running_job_has_udcs_share(kind: str) -> None:
    s = _split([(kind, "running")])
    assert s["cpu"].udcs > 0
    assert s["memory"].udcs > 0


def test_usage_split_throttled_is_lower_than_running() -> None:
    assert _split([("cpu", "throttled")])["cpu"].udcs < _split([("cpu", "running")])["cpu"].udcs


def test_usage_split_paused_and_completed_jobs_use_nothing() -> None:
    s = _split([("cpu", "paused"), ("memory", "completed"), ("cpu", "evicted")])
    assert s["cpu"].udcs == 0
    assert s["memory"].udcs == 0


@pytest.mark.parametrize("seed", range(20))
@pytest.mark.parametrize("active", [True, False])
def test_usage_split_total_is_sum_and_clamped(seed: int, active: bool) -> None:
    jobs = [("cpu", "running"), ("cpu", "running"), ("cpu", "running"), ("memory", "running")]
    s = _split(jobs, active, gpu=8 * GIB, seed=seed)
    for name in ("cpu", "memory", "gpu_util", "gpu_mem"):
        assert s[name].total == pytest.approx(s[name].udcs + s[name].non_udcs)
        assert s[name].udcs >= 0
        assert s[name].non_udcs >= 0
    assert s["cpu"].total <= 100.0
    assert s["memory"].total <= 16 * GIB
    assert s["gpu_util"].total <= 100.0
    assert s["gpu_mem"].total <= 8 * GIB


def test_usage_split_gpu_share_only_while_gpu_job_runs() -> None:
    assert _split([("gpu", "running")], gpu=8 * GIB)["gpu_util"].udcs > 0
    assert _split([("gpu", "running")], gpu=8 * GIB)["gpu_mem"].udcs > 0
    assert _split([("cpu", "running")], gpu=8 * GIB)["gpu_util"].udcs == 0
    assert _split([("gpu", "paused")], gpu=8 * GIB)["gpu_util"].udcs == 0
    assert "gpu_util" not in _split([("gpu", "running")])
