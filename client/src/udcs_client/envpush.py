"""Collecting a site-packages directory as an environment (`udcs env push`).

Unlike a project, an installed environment legitimately contains certificates, keys-named
test data and thousands of files, so the project allowlist and secret heuristic do not
apply. What does apply: links and junctions are refused and never followed, nothing
outside the directory is read, bytecode caches are dropped, and `.pth` files (startup
code hooks, which the manifest forbids) are dropped and reported. The administrator who
approves the digest is the control on content.
"""

from __future__ import annotations

import os
import re
from collections import Counter
from dataclasses import dataclass, field
from email.parser import Parser
from pathlib import Path

from udcs_shared.transfer import is_reparse

MAX_ENTRIES = 500_000
METADATA_MAX_BYTES = 1 << 20
_LOCAL = re.compile(r"\+.*$")


@dataclass
class EnvSelection:
    files: list[tuple[str, Path]] = field(default_factory=list)
    pins: dict[str, str] = field(default_factory=dict)  # normalised name -> version
    excluded: Counter = field(default_factory=Counter)
    problems: list[str] = field(default_factory=list)


def _pin(dist_info: Path, selection: EnvSelection) -> None:
    metadata = dist_info / "METADATA"
    try:
        if is_reparse(metadata) or metadata.stat().st_size > METADATA_MAX_BYTES:
            raise OSError("not a regular file of reasonable size")
        text = metadata.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        selection.problems.append(f"{dist_info.name}: cannot read METADATA ({exc})")
        return
    headers = Parser().parsestr(text, headersonly=True)
    name, version = headers.get("Name"), headers.get("Version")
    if not name or not version:
        selection.problems.append(f"{dist_info.name}: METADATA has no Name/Version")
        return
    name = re.sub(r"[-_.]+", "-", name.strip()).lower()
    version = _LOCAL.sub("", version.strip())  # 2.14.1+cu126 is pinned as 2.14.1
    if selection.pins.setdefault(name, version) != version:
        selection.problems.append(
            f"{name} is installed twice ({selection.pins[name]} and {version}); clean the directory"
        )


def collect_environment(root: Path) -> EnvSelection:
    selection = EnvSelection()
    if is_reparse(root):
        selection.problems.append(f"{root} is a link or junction; links are never followed")
        return selection
    seen = 0
    for current, dirs, names in os.walk(root, followlinks=False):
        here = Path(current)
        keep = []
        for d in sorted(dirs):
            path = here / d
            if d == "__pycache__":
                selection.excluded["__pycache__/"] += 1
            elif is_reparse(path):
                relative = path.relative_to(root).as_posix()
                selection.problems.append(
                    f"{relative}: a link or junction; links are never followed"
                )
            else:
                keep.append(d)
        dirs[:] = keep
        if here == root:
            for d in keep:
                if d.endswith(".dist-info"):
                    _pin(here / d, selection)
        for n in sorted(names):
            seen += 1
            if seen > MAX_ENTRIES:
                selection.problems.append(f"more than {MAX_ENTRIES} files in the directory")
                return selection
            path = here / n
            relative = path.relative_to(root).as_posix()
            lowered = n.casefold()
            if lowered.endswith((".pyc", ".pyo")):
                selection.excluded["bytecode"] += 1
            elif lowered.endswith(".pth"):
                selection.excluded[".pth (startup hook): " + relative] += 1
            elif is_reparse(path) or not path.is_file():
                selection.problems.append(f"{relative}: a link or special file; not followed")
            else:
                selection.files.append((relative, path))
    if not selection.pins and not selection.problems:
        selection.problems.append("no *.dist-info directories found: is this a site-packages?")
    return selection
