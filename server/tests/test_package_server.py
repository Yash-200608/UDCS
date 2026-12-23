from __future__ import annotations

import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def _tool():
    spec = importlib.util.spec_from_file_location(
        "package_server", ROOT / "tools" / "package_server.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_runtime_closure_contains_web_apps_not_dev_tools():
    closure = _tool().runtime_closure("udcs-server")
    for needed in (
        "udcs-controller",
        "udcs-portal",
        "udcs-console",
        "udcs-web-common",
        "udcs-client",
        "udcs-shared",
        "jinja2",
        "uvicorn",
        "cryptography",
        "pywin32",
        "httpx",
    ):  # httpx arrives through the udcs-shared[http] extra
        assert needed in closure, needed
    for dev in ("pytest", "ruff", "udcs-agent"):
        assert dev not in closure, dev


def test_source_packages_cover_every_udcs_distribution():
    tool = _tool()
    udcs = {n for n in tool.runtime_closure("udcs-server") if n.startswith("udcs")}
    names = {p.replace("_", "-") for p in tool.SOURCE_PACKAGES}
    assert names == udcs


def test_entry_points_are_admin_and_service():
    tool = _tool()
    assert set(tool.ENTRY) == {
        "run_service.py",
        "run_admin.py",
        "run_configure.py",
        "run_remove.py",
    }
    assert "udcs_server.service" in tool.ENTRY["run_service.py"]
