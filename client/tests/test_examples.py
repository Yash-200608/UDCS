"""The CIFAR-10 example's project file must load as shipped: it is what a researcher
copies before `udcs env use`."""

from __future__ import annotations

from pathlib import Path

from udcs_client.spec import load_spec

EXAMPLES = Path(__file__).parents[2] / "examples"


def test_cifar10_project_file_loads():
    load_spec(EXAMPLES / "cifar10_train" / "udcs.toml")
