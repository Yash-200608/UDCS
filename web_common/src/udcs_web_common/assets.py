"""Content-hashed static asset names.

``AssetMap.build`` walks a static directory and maps each file's relative posix name to a
hashed name ``<stem>.<sha256[:8]><suffix>`` (directories are kept). Templates call
``url(name)``, which always returns the hashed ``/static/...`` URL so browsers can cache
it forever.

``resolve`` serves a request path back to a file. It accepts the hashed name and also the
original relative name. The second form exists only because CSS ``url()`` references in
``tokens.css`` (the fonts) are relative and unhashed. It never builds a filesystem path
from the caller's string: only exact keys of the prebuilt maps are looked up, so traversal
inputs such as ``../x``, absolute paths or backslashes return ``None``.
"""

from __future__ import annotations

import hashlib
from pathlib import Path, PurePosixPath


class AssetMap:
    def __init__(self, hashed_to_path: dict[str, Path], name_to_hashed: dict[str, str]) -> None:
        self._by_hashed = dict(hashed_to_path)
        self._by_name = dict(name_to_hashed)
        self._by_original = {name: self._by_hashed[h] for name, h in name_to_hashed.items()}

    @classmethod
    def build(cls, static_dir: Path) -> AssetMap:
        root = Path(static_dir).resolve()
        hashed_to_path: dict[str, Path] = {}
        name_to_hashed: dict[str, str] = {}
        for path in sorted(root.rglob("*")):
            if not path.is_file():
                continue
            rel = PurePosixPath(path.relative_to(root).as_posix())
            digest = hashlib.sha256(path.read_bytes()).hexdigest()[:8]
            hashed = str(rel.with_name(f"{rel.stem}.{digest}{rel.suffix}"))
            hashed_to_path[hashed] = path
            name_to_hashed[str(rel)] = hashed
        return cls(hashed_to_path, name_to_hashed)

    def url(self, name: str) -> str:
        """Hashed URL for an original relative name. Raises KeyError for unknown names."""
        return "/static/" + self._by_name[name]

    def is_hashed(self, name: str) -> bool:
        """True if `name` is a content-hashed name (safe to cache forever)."""
        return name in self._by_hashed

    def resolve(self, hashed: str) -> Path | None:
        """File for a hashed name or an original relative name; ``None`` otherwise."""
        return self._by_hashed.get(hashed) or self._by_original.get(hashed)
