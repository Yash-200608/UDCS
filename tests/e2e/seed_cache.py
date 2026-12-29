"""A verified cache of blobs for the opt-in CIFAR test, so a run need not upload 4 GB.

Only blob files are kept, each named by its SHA-256: no database, credential, key or
job state. The cache lives outside pytest's directories and is copied, never linked,
so a test cannot change it. See tests/README.md.

    python tests/e2e/seed_cache.py save <run-dir>
"""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import sys
import tempfile
import warnings
from collections.abc import Iterator
from pathlib import Path

from sqlalchemy import select

from udcs_controller.auth.models import User
from udcs_controller.database.base import utcnow
from udcs_controller.packages.models import Blob, BlobOwner
from udcs_shared.transfer import BLOCK, is_reparse, sha256_file

_SHARD = re.compile(r"[0-9a-f]{2}")
_NAME = re.compile(r"[0-9a-f]{64}")


def cache_dir() -> Path | None:
    """Where the blobs are kept; None if UDCS_TEST_CACHE is `off`."""
    value = os.environ.get("UDCS_TEST_CACHE", "")
    if value.lower() == "off":
        return None
    return Path(value).absolute() if value else Path.home() / "udcs-test-cache" / "blobs"


def unsafe_reason(directory: Path) -> str | None:
    """Why another ordinary account could change what `directory` holds, or None.
    Reads the owner and DACL; changes nothing. Windows only."""
    if is_reparse(directory):
        return f"{directory} is a reparse point"
    if sys.platform != "win32":
        return None

    import ntsecuritycon as con
    import win32api
    import win32security

    token = win32security.OpenProcessToken(win32api.GetCurrentProcess(), win32security.TOKEN_QUERY)
    me = win32security.GetTokenInformation(token, win32security.TokenUser)[0]
    trusted = {
        win32security.ConvertSidToStringSid(me),
        "S-1-5-18",  # SYSTEM
        "S-1-5-32-544",  # Administrators
        "S-1-3-4",  # OWNER RIGHTS: the owner is checked below
    }
    write = (
        con.FILE_WRITE_DATA
        | con.FILE_APPEND_DATA
        | con.FILE_DELETE_CHILD
        | con.DELETE
        | con.WRITE_DAC
        | con.WRITE_OWNER
        | con.GENERIC_WRITE
        | con.GENERIC_ALL
    )
    descriptor = win32security.GetNamedSecurityInfo(
        str(directory),
        win32security.SE_FILE_OBJECT,
        win32security.OWNER_SECURITY_INFORMATION | win32security.DACL_SECURITY_INFORMATION,
    )
    owner = win32security.ConvertSidToStringSid(descriptor.GetSecurityDescriptorOwner())
    if owner not in trusted:
        return f"{directory} is owned by {owner}"
    dacl = descriptor.GetSecurityDescriptorDacl()
    if dacl is None:
        return f"{directory} has no DACL (everyone has full access)"
    for index in range(dacl.GetAceCount()):
        ace = dacl.GetAce(index)
        (kind, _flags), mask, sid = ace[0], ace[1], ace[-1]
        if kind == win32security.ACCESS_DENIED_ACE_TYPE:
            continue
        name = win32security.ConvertSidToStringSid(sid)
        # CREATOR OWNER only ever reaches whoever could already create something here.
        if name not in trusted and name != "S-1-3-0" and mask & write:
            return f"{directory} grants write access to {name}"
    return None


def _usable(directory: Path) -> bool:
    reason = unsafe_reason(directory)
    if reason:
        warnings.warn(f"seed cache not used: {reason}", stacklevel=2)
    return reason is None


def _entries(store: Path) -> Iterator[tuple[str, Path]]:
    """(sha256, path) of every plain file in `store` laid out as `<aa>/<sha256>`."""
    if not store.is_dir() or is_reparse(store):
        return
    for shard in store.iterdir():
        if not _SHARD.fullmatch(shard.name) or is_reparse(shard) or not shard.is_dir():
            continue
        for path in shard.iterdir():
            name = path.name
            if _NAME.fullmatch(name) and name[:2] == shard.name:
                if not is_reparse(path) and path.is_file():
                    yield name, path


def _copy_verified(source: Path, sha256: str, targets: list[Path]) -> int | None:
    """Copy while hashing. The targets appear only if the bytes read are the named ones;
    returns their size, or None if they are not."""
    digest = hashlib.sha256()
    size = 0
    partials: list[Path] = []
    handles = []
    try:
        for target in targets:
            target.parent.mkdir(parents=True, exist_ok=True)
            fd, partial = tempfile.mkstemp(dir=target.parent, suffix=".part")
            partials.append(Path(partial))
            handles.append(os.fdopen(fd, "wb"))
        with open(source, "rb") as handle:
            while block := handle.read(BLOCK):
                digest.update(block)
                size += len(block)
                for out in handles:
                    out.write(block)
        for out in handles:
            out.close()
        if digest.hexdigest() != sha256:
            return None
        for partial, target in zip(partials, targets, strict=True):
            os.replace(partial, target)
        return size
    finally:
        for out in handles:
            out.close()
        for partial in partials:
            partial.unlink(missing_ok=True)


def save(run_dir: Path) -> int:
    """Add the blobs of a test run (its controller store and node cache) to the cache.
    Returns how many were added."""
    root = cache_dir()
    if root is None:
        return 0
    root.mkdir(parents=True, exist_ok=True)
    if not _usable(root):
        return 0
    added = 0
    done: set[str] = set()
    shards: dict[str, bool] = {}
    for store in (run_dir / "blobs", run_dir / "node" / "cas"):
        for sha256, source in _entries(store):
            if sha256 in done:
                continue
            shard = root / sha256[:2]
            if shard.name not in shards:
                if not is_reparse(shard):
                    shard.mkdir(exist_ok=True)
                shards[shard.name] = _usable(shard)
            target = shard / sha256
            if not shards[shard.name] or is_reparse(target):
                continue
            if target.is_file() and sha256_file(target) == sha256:
                done.add(sha256)
            elif _copy_verified(source, sha256, [target]) is not None:
                done.add(sha256)
                added += 1
    return added


def load(store: Path, node_data: Path, sessions, owner: str = "itadmin") -> int:
    """Put every cached blob that verifies into the controller's `store`, owned only by
    `owner`, and into the node's cache. An entry that does not verify is deleted, so it
    is uploaded as usual. Returns how many were loaded."""
    root = cache_dir()
    if root is None or not os.path.lexists(root) or not _usable(root):
        return 0
    loaded: dict[str, int] = {}
    shards: dict[str, bool] = {}
    for sha256, entry in _entries(root):
        shard = sha256[:2]
        if shard not in shards:
            shards[shard] = _usable(entry.parent)
        if not shards[shard]:
            continue
        targets = [base / shard / sha256 for base in (store, node_data / "cas")]
        size = _copy_verified(entry, sha256, targets)
        if size is None:
            warnings.warn(f"seed cache: deleting corrupt entry {sha256}", stacklevel=2)
            entry.unlink(missing_ok=True)
        else:
            loaded[sha256] = size
    # One short transaction after the copying: SQLite would otherwise stay locked
    # against the running controller for as long as the files take.
    with sessions() as db:
        user_id = db.scalars(select(User.id).where(User.username == owner)).one()
        blobs = set(db.scalars(select(Blob.sha256)))
        owned = set(db.scalars(select(BlobOwner.sha256).where(BlobOwner.user_id == user_id)))
        now = utcnow()
        db.add_all(
            Blob(sha256=sha, size=size, created_at=now)
            for sha, size in loaded.items()
            if sha not in blobs
        )
        db.flush()
        db.add_all(
            BlobOwner(sha256=sha, user_id=user_id, created_at=now)
            for sha in loaded
            if sha not in owned
        )
        db.commit()
    return len(loaded)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Cache the blobs of a CIFAR test run.")
    commands = parser.add_subparsers(dest="command", required=True)
    saving = commands.add_parser("save", help="add an existing run directory's blobs")
    saving.add_argument("run_dir", type=Path, help="the test's tmp_path: holds blobs/ and node/")
    run_dir = parser.parse_args(argv).run_dir
    if cache_dir() is None:
        print("UDCS_TEST_CACHE is off: nothing saved", file=sys.stderr)
        return 1
    if not (run_dir / "blobs").is_dir() and not (run_dir / "node" / "cas").is_dir():
        print(f"no blob store in {run_dir}", file=sys.stderr)
        return 1
    added = save(run_dir)
    print(f"added {added} blob(s) to {cache_dir()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
