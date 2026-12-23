"""`KEY=value` settings files read by each service at start (config\\<service>.env).

One setting per line, no quoting: a value runs to the end of its line. Values may not
contain line breaks or NUL, so one value can never inject another setting."""

from __future__ import annotations

import os
from pathlib import Path

HEADER = "# Written by the UDCS Server installer. Edit with care; restart the service after.\n"


def read(path: Path) -> dict[str, str]:
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return {}
    out: dict[str, str] = {}
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        key, _, value = line.partition("=")
        out[key.strip()] = value
    return out


def merge_write(path: Path, desired: dict[str, str], *, keep_existing: bool) -> None:
    for key, value in desired.items():
        if any(c in value for c in "\r\n\x00") or any(c in key for c in "=\r\n\x00 "):
            raise ValueError(f"setting {key} has a character that is not allowed")
    current = read(path) if keep_existing else {}
    merged = dict(desired)
    merged.update(current)  # on upgrade an existing value wins
    body = HEADER + "".join(f"{k}={merged[k]}\n" for k in sorted(merged))
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(body, encoding="utf-8")
    os.replace(tmp, path)
