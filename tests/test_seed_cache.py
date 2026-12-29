"""The opt-in CIFAR test's blob cache (tests/e2e/seed_cache.py), with blobs of a few bytes."""

from __future__ import annotations

import hashlib
import importlib.util
import os
import sys
from pathlib import Path

import pytest
from sqlalchemy import select

from udcs_controller.auth.permissions import Role
from udcs_controller.auth.service import create_user
from udcs_controller.config import Settings
from udcs_controller.database.migrate import upgrade_to_head
from udcs_controller.main import create_app
from udcs_controller.packages.models import Blob, BlobOwner

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="Windows ACLs and junctions")

_spec = importlib.util.spec_from_file_location(
    "seed_cache", Path(__file__).parent / "e2e" / "seed_cache.py"
)
seed_cache = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(seed_cache)


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _put(store: Path, data: bytes, name: str | None = None) -> Path:
    name = name or _sha(data)
    path = store / name[:2] / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path


def _files(root: Path) -> list[str]:
    return sorted(p.name for p in root.rglob("*") if p.is_file())


@pytest.fixture
def cache(tmp_path, monkeypatch) -> Path:
    root = tmp_path / "cache"
    root.mkdir()
    monkeypatch.setenv("UDCS_TEST_CACHE", str(root))
    return root


@pytest.fixture
def world(tmp_path):
    app = create_app(
        Settings(
            database_url=f"sqlite:///{(tmp_path / 'seed.db').as_posix()}",
            blob_dir=str(tmp_path / "store"),
            log_json=False,
        )
    )
    upgrade_to_head(app.state.engine)
    with app.state.sessionmaker() as db:
        ids = {
            name: create_user(
                db, username=name, display_name=name, password="seed-test-pass", role=role
            ).id
            for name, role in (("itadmin", Role.ADMIN), ("ada", Role.RESEARCHER))
        }
        db.commit()
    yield app.state.blob_store.root, tmp_path / "node", app.state.sessionmaker, ids
    app.state.engine.dispose()


def _load(world) -> int:
    store, node, sessions, _ids = world
    return seed_cache.load(store, node, sessions)


def _rows(world) -> tuple[dict, list]:
    with world[2]() as db:
        blobs = {b.sha256: b.size for b in db.scalars(select(Blob))}
        owners = [(o.sha256, o.user_id) for o in db.scalars(select(BlobOwner))]
    return blobs, owners


def test_default_location_is_in_the_home_directory(tmp_path, monkeypatch):
    monkeypatch.delenv("UDCS_TEST_CACHE", raising=False)
    monkeypatch.setattr(Path, "home", classmethod(lambda _cls: tmp_path))
    assert seed_cache.cache_dir() == tmp_path / "udcs-test-cache" / "blobs"


def test_save_takes_verified_blobs_from_both_stores_and_nothing_else(tmp_path, cache):
    run = tmp_path / "run"
    _put(run / "blobs", b"uploaded")
    _put(run / "node" / "cas", b"downloaded")
    _put(run / "node" / "cas", b"uploaded")  # in both: saved once
    _put(run / "blobs", b"not what the name says", name=_sha(b"something else"))
    _put(run / "node" / "cas", b"partial", name=_sha(b"partial") + ".part")
    _put(run / "blobs", b"short name", name="abcd")
    _put(run / "blobs", b"upper case", name=_sha(b"upper case").upper())
    wrong_shard = run / "blobs" / "zz" / _sha(b"wrong shard")
    wrong_shard.parent.mkdir()
    wrong_shard.write_bytes(b"wrong shard")
    for secret in ("e2e.db", "server.key", "ca.pem", "node/credential.bin"):
        (run / secret).write_bytes(b"secret")

    assert seed_cache.save(run) == 2

    assert _files(cache) == sorted([_sha(b"uploaded"), _sha(b"downloaded")])
    assert (cache / _sha(b"uploaded")[:2] / _sha(b"uploaded")).read_bytes() == b"uploaded"
    assert seed_cache.save(run) == 0  # already there


def test_save_uses_the_good_copy_and_replaces_a_corrupt_entry(tmp_path, cache):
    run = tmp_path / "run"
    sha = _sha(b"content")
    _put(run / "blobs", b"damaged", name=sha)
    _put(run / "node" / "cas", b"content")
    entry = _put(cache, b"rotten", name=sha)
    assert seed_cache.save(run) == 1
    assert entry.read_bytes() == b"content"


def test_load_fills_both_stores_and_only_the_admin_owns_the_blobs(cache, world):
    store, node, _sessions, ids = world
    _put(cache, b"one")
    _put(cache, b"three")

    assert _load(world) == 2

    for root in (store, node / "cas"):
        assert (root / _sha(b"one")[:2] / _sha(b"one")).read_bytes() == b"one"
        assert (root / _sha(b"three")[:2] / _sha(b"three")).read_bytes() == b"three"
    blobs, owners = _rows(world)
    assert blobs == {_sha(b"one"): 3, _sha(b"three"): 5}
    assert sorted(owners) == sorted((sha, ids["itadmin"]) for sha in blobs)
    assert _load(world) == 2  # loading twice adds no rows
    assert _rows(world)[1] == owners


@pytest.mark.parametrize("content", [b"tampereD", b"cut", b""])
def test_load_skips_and_deletes_an_entry_that_is_not_what_its_name_says(cache, world, content):
    store, node, _sessions, _ids = world
    bad = _put(cache, content, name=_sha(b"tampered"))
    _put(cache, b"good")

    assert _load(world) == 1

    assert not bad.exists()
    assert _files(store) == [_sha(b"good")]
    assert _files(node / "cas") == [_sha(b"good")]
    assert list(_rows(world)[0]) == [_sha(b"good")]


def test_load_ignores_what_is_not_an_entry_and_leaves_it_alone(cache, world):
    kept = [
        _put(cache, b"x", name=_sha(b"x") + ".part"),
        _put(cache, b"x", name="notes.txt"),
        _put(cache, b"x", name="a" * 63),
    ]
    misplaced = cache / "zz" / _sha(b"x")
    misplaced.parent.mkdir()
    misplaced.write_bytes(b"x")
    assert _load(world) == 0
    assert all(path.exists() for path in [*kept, misplaced])
    assert _rows(world) == ({}, [])


def test_changing_a_loaded_file_leaves_the_cache_intact(cache, world):
    store, node, _sessions, _ids = world
    entry = _put(cache, b"pristine")
    _load(world)
    sha = _sha(b"pristine")
    for root in (store, node / "cas"):
        loaded = root / sha[:2] / sha
        assert not os.path.samefile(loaded, entry)
        loaded.write_bytes(b"modified by a test")
    assert entry.read_bytes() == b"pristine"


def test_a_junction_is_never_followed(tmp_path, cache, world):
    import _winapi

    sha = _sha(b"elsewhere")
    outside = tmp_path / "outside"
    target = _put(outside, b"not the named content", name=sha)
    _winapi.CreateJunction(str(target.parent), str(cache / sha[:2]))

    assert _load(world) == 0
    assert target.read_bytes() == b"not the named content"  # neither loaded nor deleted

    run = tmp_path / "run"
    _put(run / "blobs", b"elsewhere")
    assert seed_cache.save(run) == 0  # nor written through
    assert target.read_bytes() == b"not the named content"


def test_a_cache_that_is_itself_a_junction_is_refused(tmp_path, world, monkeypatch):
    import _winapi

    real = tmp_path / "real"
    _put(real, b"data")
    _winapi.CreateJunction(str(real), str(tmp_path / "link"))
    monkeypatch.setenv("UDCS_TEST_CACHE", str(tmp_path / "link"))
    with pytest.warns(UserWarning, match="reparse point"):
        assert _load(world) == 0


def test_a_symlinked_entry_is_ignored(tmp_path, cache, world):
    target = tmp_path / "target"
    target.write_bytes(b"linked")
    link = cache / _sha(b"linked")[:2] / _sha(b"linked")
    link.parent.mkdir()
    try:
        link.symlink_to(target)
    except OSError:
        pytest.skip("this account may not create symbolic links")
    assert _load(world) == 0
    assert link.is_symlink() and target.read_bytes() == b"linked"


def test_off_neither_loads_nor_saves(tmp_path, world, monkeypatch):
    monkeypatch.setenv("UDCS_TEST_CACHE", "off")
    monkeypatch.chdir(tmp_path)
    run = tmp_path / "run"
    _put(run / "blobs", b"data")
    assert seed_cache.cache_dir() is None
    assert seed_cache.save(run) == 0
    assert _load(world) == 0
    assert not (tmp_path / "off").exists()


def test_a_cache_other_accounts_can_write_is_not_used(tmp_path, world, monkeypatch):
    import win32file
    import win32security

    # The ACL is given at creation, to a directory of this test's own: none is changed.
    attributes = win32security.SECURITY_ATTRIBUTES()
    attributes.SECURITY_DESCRIPTOR = (
        win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(
            "D:P(A;OICI;FA;;;OW)(A;OICI;FA;;;SY)(A;OICI;0x1301bf;;;BU)",
            win32security.SDDL_REVISION_1,
        )
    )
    open_to_all = tmp_path / "shared"
    win32file.CreateDirectory(str(open_to_all), attributes)
    _put(open_to_all, b"planted")
    monkeypatch.setenv("UDCS_TEST_CACHE", str(open_to_all))
    run = tmp_path / "run"
    _put(run / "blobs", b"data")

    with pytest.warns(UserWarning, match="S-1-5-32-545"):
        assert _load(world) == 0
    with pytest.warns(UserWarning, match="S-1-5-32-545"):
        assert seed_cache.save(run) == 0
    assert _files(open_to_all) == [_sha(b"planted")]


def test_a_directory_of_this_account_is_accepted(cache):
    assert seed_cache.unsafe_reason(cache) is None


def test_command_line_save(tmp_path, cache, capsys):
    run = tmp_path / "run"
    _put(run / "node" / "cas", b"data")
    assert seed_cache.main(["save", str(run)]) == 0
    assert "1 blob" in capsys.readouterr().out
    assert _files(cache) == [_sha(b"data")]


def test_command_line_save_of_a_directory_that_is_no_run_fails(tmp_path, cache, capsys):
    assert seed_cache.main(["save", str(tmp_path / "nothing")]) == 1
    assert "no blob store" in capsys.readouterr().err
