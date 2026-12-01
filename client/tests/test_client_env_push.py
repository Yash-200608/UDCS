"""`udcs env push`: an installed site-packages becomes a registered, unapproved environment."""

from __future__ import annotations

import json
import os

import pytest

from udcs_client.output import Exit


def _dist(root, name, version, files):
    info = root / f"{name}-{version}.dist-info"
    info.mkdir(parents=True)
    (info / "METADATA").write_text(
        f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n\nbody", encoding="utf-8"
    )
    for relative, content in files.items():
        target = root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)


@pytest.fixture
def site(tmp_path):
    root = tmp_path / "site-packages"
    _dist(root, "Torch_Like", "2.14.1+cu126", {"torchlike/__init__.py": b"x = 1\n"})
    _dist(root, "typing_extensions", "4.16.0", {"typing_extensions.py": b"y = 2\n"})
    (root / "torchlike" / "__pycache__").mkdir()
    (root / "torchlike" / "__pycache__" / "a.cpython-312.pyc").write_bytes(b"\0")
    (root / "stray.pyc").write_bytes(b"\0")
    (root / "hook.pth").write_text("import os\n", encoding="utf-8")
    return root


def _push(logged_in, site):
    return logged_in(
        "env",
        "push",
        str(site),
        "--name",
        "torch-py312",
        "--python",
        "3.12",
        "--platform",
        "win_amd64",
        "--yes",
    )


def test_env_push_registers_environment_awaiting_approval(h, logged_in, app, site):
    pushed = _push(logged_in, site)
    assert pushed.code == 0, pushed.err
    assert "awaiting administrator approval" in pushed.out and ".pth" in pushed.out
    digest = next(
        line.split()[-1] for line in pushed.out.splitlines() if "registered environment" in line
    )
    admin = h.api_client(app, "admin")
    manifest = admin.get(f"/packages/{digest}").json()["manifest"]
    assert manifest["kind"] == "environment" and manifest["python"] == "3.12"
    assert manifest["platform"] == "win_amd64"
    assert manifest["lock"] == [
        {"name": "torch-like", "version": "2.14.1"},  # local label dropped, name normalised
        {"name": "typing-extensions", "version": "4.16.0"},
    ]
    paths = [f["path"] for f in manifest["files"]]
    assert "torchlike/__init__.py" in paths
    assert not any(p.endswith((".pyc", ".pth")) for p in paths)
    assert "torch-py312" not in logged_in("env", "list").out  # unusable until approved
    assert admin.post(f"/admin/packages/{digest}/approve").status_code == 200
    assert "torch-py312" in logged_in("env", "list").out


def test_env_push_refuses_over_policy_before_uploading(logged_in, app, site):
    app.state.settings = app.state.settings.model_copy(
        update={"package_policy_json": json.dumps({"max_environment_files": 2})}
    )
    result = _push(logged_in, site)
    assert result.code == Exit.INVALID and "more than 2 files" in result.err
    assert logged_in.sent("POST", "/blobs/uploads") == 0


def test_env_push_needs_dist_info(logged_in, tmp_path):
    plain = tmp_path / "plain"
    plain.mkdir()
    (plain / "a.py").write_text("1", encoding="utf-8")
    result = _push(logged_in, plain)
    assert result.code == Exit.INVALID and "dist-info" in result.err


def test_env_push_refuses_links(logged_in, site, tmp_path):
    target = tmp_path / "outside"
    target.mkdir()
    try:
        os.symlink(target, site / "linked", target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable")
    result = _push(logged_in, site)
    assert result.code == Exit.INVALID and "linked" in result.err
    assert logged_in.sent("POST", "/blobs/uploads") == 0
