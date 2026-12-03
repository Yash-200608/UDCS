"""The per-session upload workspace: where an uploaded project folder lives for up to an hour.

SECURITY-CRITICAL. Every file name comes from the browser (the multipart `filename`, which
for a JavaScript upload is `webkitRelativePath`) and is hostile until proven otherwise.
Nothing is converted or "fixed": a bad name refuses the whole upload.

Layers, in the order they run for each file (`Workspace.begin`):

1. `name_problem`: no backslash (never converted to "/"), no absolute or drive-relative
   name, no `..`, empty or `.` segment, control character or NUL, trailing dot or space,
   Windows device name; then `udcs_shared.packages.path_problem`, the package contract.
2. Collisions: the same path case-insensitively (a.py / A.py), and a file that is also a
   directory (a / a/b.py), judged on the NFC-casefolded name as Windows would.
3. Caps from the controller's PackagePolicy (`Limits`), enforced while bytes arrive.
4. The joined path must resolve inside the workspace root (`resolve` + `is_relative_to`).
5. The file is opened with O_CREAT|O_EXCL (never overwrites, never follows a link there).

A workspace is `<base>/<128-bit random hex>/`. `Workspace` never creates links, so no
link can exist inside it.
"""

from __future__ import annotations

import os
import re
import secrets
import shutil
import threading
import unicodedata
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import BinaryIO

from udcs_shared.packages import path_problem

WID = re.compile(r"^[0-9a-f]{32}$")
TTL = timedelta(hours=1)
MAX_NAME_CHARS = 240  # path_problem's own limit; also bounds what is ever examined
_DRIVE = re.compile(r"^[A-Za-z]:")
_FREE_SPACE_FACTOR = 2
MAX_DEPTH = 16  # path segments, file name included
_DEVICES = {"con", "prn", "aux", "nul"}
_DEVICE_NUMBERED = re.compile(r"^(?:com|lpt)[0-9\u00b9\u00b2\u00b3]$")
_O_FLAGS = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
_O_FLAGS |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)


class UploadRefused(Exception):
    """The upload is refused as a whole. `reason` is safe to show (it quotes names only
    through `shown`); `status` is the HTTP status to answer with."""

    def __init__(self, reason: str, status: int = 400) -> None:
        super().__init__(reason)
        self.reason = reason
        self.status = status


@dataclass(frozen=True)
class Limits:
    max_files: int
    max_file_bytes: int
    max_package_bytes: int

    @classmethod
    def from_policy(cls, policy) -> Limits:
        return cls(policy.max_files, policy.max_file_bytes, policy.max_package_bytes)


def shown(name: str, limit: int = 60) -> str:
    """A client-supplied name as quoted, escaped text for a message (control characters
    and bidi marks appear as escapes, long names are clipped)."""
    clipped = name if len(name) <= limit else name[:limit] + "..."
    return repr(clipped)


def name_problem(name: str) -> str | None:
    """None if `name` is an acceptable relative path with "/" separators, else why not."""
    if not name:
        return "the name is empty"
    if len(name) > MAX_NAME_CHARS:
        return f"the name is longer than {MAX_NAME_CHARS} characters"
    if any(ord(c) < 32 or ord(c) == 127 for c in name):
        return "the name contains a control or NUL character"
    if "\\" in name:
        return "the name contains a backslash (use folders, not backslash paths)"
    if name.startswith("/"):
        return "the name is an absolute path"
    if _DRIVE.match(name):
        return "the name starts with a drive letter"
    segments = name.split("/")
    if any(segment == ".." for segment in segments):
        return "the name contains a '..' segment"
    if any(segment == "" for segment in segments):
        return "the name has an empty segment"
    for segment in segments:
        stem = segment.partition(".")[0].rstrip(" \u00a0").casefold()
        if stem in _DEVICES or _DEVICE_NUMBERED.match(stem):
            return "the name is a reserved Windows device name"
    return path_problem(name)


def _folded(name: str) -> str:
    return unicodedata.normalize("NFC", name).casefold()


def _remove_tree(path: Path) -> None:
    shutil.rmtree(path, ignore_errors=True)


class Part:
    """One file being written. `write` enforces the byte caps; `close` is idempotent."""

    def __init__(self, workspace: Workspace, name: str, handle: BinaryIO) -> None:
        self._workspace = workspace
        self.name = name
        self._handle: BinaryIO | None = handle
        self.size = 0

    def write(self, data: bytes) -> None:
        if not data:
            return
        limits = self._workspace.limits
        self.size += len(data)
        self._workspace.total += len(data)
        if self.size > limits.max_file_bytes:
            raise UploadRefused(
                f"{shown(self.name)} is larger than this deployment accepts "
                f"({limits.max_file_bytes} bytes per file)",
                413,
            )
        if self._workspace.total > limits.max_package_bytes:
            raise UploadRefused(
                f"the project is larger than this deployment accepts "
                f"({limits.max_package_bytes} bytes in total)",
                413,
            )
        assert self._handle is not None
        self._handle.write(data)

    def close(self) -> None:
        if self._handle is not None:
            self._handle.close()
            self._handle = None


class Workspace:
    def __init__(self, base: Path, wid: str, limits: Limits | None = None) -> None:
        if not WID.match(wid):
            raise ValueError("not a workspace id")
        self.wid = wid
        self.root = (base / wid).resolve()
        self.limits = limits or Limits(10_000, 256 * 2**20, 2**30)
        self.total = 0
        self._files: set[str] = set()  # folded names of files
        self._dirs: set[str] = set()  # folded names of directories
        self._open: Part | None = None

    # -- creating and finding ------------------------------------------------------------

    @classmethod
    def create(cls, base: Path, limits: Limits | None = None) -> Workspace:
        """A new, empty workspace under `base` (owner-only on POSIX)."""
        base.mkdir(parents=True, exist_ok=True)
        wid = secrets.token_hex(16)
        (base / wid).mkdir(mode=0o700)
        return cls(base, wid, limits)

    @classmethod
    def open(cls, base: Path, wid: str | None) -> Workspace | None:
        """An existing workspace, or None (unknown id, or the id is not a 32-hex name)."""
        if not wid or not WID.match(wid) or not (base / wid).is_dir():
            return None
        return cls(base, wid)

    # -- writing -------------------------------------------------------------------------

    @property
    def count(self) -> int:
        return len(self._files)

    def begin(self, name: str) -> Part:
        """Validate `name` and open its file. Raises UploadRefused; the caller must close
        the returned Part and, on any exception, `delete()` the workspace."""
        if self._open is not None:
            self._open.close()
            self._open = None
        problem = name_problem(name)
        if problem:
            raise UploadRefused(f"{shown(name)} is not allowed: {problem}")
        if self.count >= self.limits.max_files:
            raise UploadRefused(
                f"too many files: this deployment accepts at most {self.limits.max_files}", 413
            )
        folded = _folded(name)
        parts = folded.split("/")
        if len(parts) > MAX_DEPTH:
            raise UploadRefused(
                f"{shown(name)} is nested too deeply: at most {MAX_DEPTH} folder levels", 413
            )
        prefixes = {"/".join(parts[:i]) for i in range(1, len(parts))}
        if len(self._dirs | prefixes) > self.limits.max_files:
            raise UploadRefused(
                f"too many folders: this deployment accepts at most {self.limits.max_files}", 413
            )
        if folded in self._files:
            raise UploadRefused(
                f"{shown(name)} is not allowed: the same file name appears twice "
                "(names are compared without regard to upper or lower case)"
            )
        if folded in self._dirs or prefixes & self._files:
            raise UploadRefused(
                f"{shown(name)} is not allowed: a name is used both as a file and as a folder"
            )
        target = self.root.joinpath(*name.split("/"))
        if not target.resolve().is_relative_to(self.root):  # defence in depth
            raise UploadRefused(f"{shown(name)} is not allowed: it leaves the project folder")
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            if not target.parent.resolve().is_relative_to(self.root):
                raise UploadRefused(f"{shown(name)} is not allowed: it leaves the project folder")
            descriptor = os.open(target, _O_FLAGS, 0o600)
        except FileExistsError:
            raise UploadRefused(
                f"{shown(name)} is not allowed: it clashes with another name"
            ) from None
        except OSError:
            raise UploadRefused(f"{shown(name)} could not be stored on this server") from None
        self._files.add(folded)
        self._dirs |= prefixes
        part = Part(self, name, os.fdopen(descriptor, "wb"))
        self._open = part
        return part

    def write_stream(self, name: str, stream: Iterable[bytes]) -> int:
        """Store `stream` (an iterable of byte chunks) as `name`; returns its size."""
        part = self.begin(name)
        try:
            for chunk in stream:
                part.write(chunk)
        finally:
            part.close()
        return part.size

    # -- reading -------------------------------------------------------------------------

    def project_dir(self) -> Path:
        """Where `udcs.toml` is: the root, or the one folder an upload of a whole project
        folder wraps everything in (webkitRelativePath starts with the folder's name)."""
        if (self.root / "udcs.toml").is_file():
            return self.root
        entries = list(os.scandir(self.root))
        if len(entries) == 1 and entries[0].is_dir(follow_symlinks=False):
            return Path(entries[0].path)
        return self.root

    def files(self) -> list[tuple[str, int]]:
        """Every file as (path relative to the project folder, size), sorted. Links are
        never followed (none can exist; this is a second guard)."""
        base = self.project_dir()
        found: list[tuple[str, int]] = []
        for current, _dirs, names in os.walk(base, followlinks=False):
            for file_name in names:
                path = Path(current) / file_name
                if path.is_symlink():
                    continue
                found.append((path.relative_to(base).as_posix(), path.stat().st_size))
        return sorted(found)

    def delete(self) -> None:
        if self._open is not None:
            self._open.close()
            self._open = None
        _remove_tree(self.root)


def remove_workspace(base: Path, wid: str | None) -> None:
    """Delete workspace `wid` under `base`; ignores anything that is not a workspace id."""
    if wid and WID.match(wid):
        _remove_tree(base / wid)


def sweep_workspaces(base: Path, now: datetime, ttl: timedelta = TTL) -> int:
    """Remove workspaces (32-hex directories directly under `base`) not modified for
    `ttl`: orphans of an upload that died, a restart, or a session that ended. Anything
    else under `base` is left alone. Returns how many were removed."""
    removed = 0
    try:
        entries = list(os.scandir(base))
    except FileNotFoundError:
        return 0
    cutoff = now.timestamp() - ttl.total_seconds()
    for entry in entries:
        if not WID.match(entry.name) or not entry.is_dir(follow_symlinks=False):
            continue
        try:
            modified = entry.stat(follow_symlinks=False).st_mtime
        except OSError:
            continue
        if modified <= cutoff:
            _remove_tree(Path(entry.path))
            removed += 1
    return removed


def free_space_problem(base: Path, limits: Limits) -> str | None:
    """None if `base`'s disk has at least twice the package cap free, else a message."""
    base.mkdir(parents=True, exist_ok=True)
    free = shutil.disk_usage(base).free
    if free < _FREE_SPACE_FACTOR * limits.max_package_bytes:
        return "this server doesn't have enough free disk space for an upload right now"
    return None


_reserved = 0
_reserve_lock = threading.Lock()


def reserve_space(base: Path, limits: Limits, declared: int | None) -> int:
    """Reserve disk for one upload (min(declared length, package cap)) so concurrent
    uploads cannot jointly oversubscribe the disk. Needs free - already reserved >= 2x
    the reservation. Returns the amount; the caller must `release_space` it."""
    global _reserved
    amount = (
        limits.max_package_bytes if declared is None else min(declared, limits.max_package_bytes)
    )
    base.mkdir(parents=True, exist_ok=True)
    with _reserve_lock:
        free = shutil.disk_usage(base).free
        if free - _reserved < _FREE_SPACE_FACTOR * amount:
            raise UploadRefused(
                "this server doesn't have enough free disk space for an upload right now", 503
            )
        _reserved += amount
    return amount


def release_space(amount: int) -> None:
    global _reserved
    with _reserve_lock:
        _reserved = max(0, _reserved - amount)
