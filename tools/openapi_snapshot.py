"""Write or check docs/api/openapi.json, the committed snapshot of the controller's API.

uv run python tools/openapi_snapshot.py           # regenerate the snapshot
uv run python tools/openapi_snapshot.py --check   # exit 1 if it is out of date
"""

from __future__ import annotations

import argparse
import difflib
import sys
from pathlib import Path

from udcs_controller.openapi_snapshot import canonical_openapi

SNAPSHOT = Path(__file__).resolve().parent.parent / "docs" / "api" / "openapi.json"
DIFF_LINES = 40


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="compare, do not write")
    args = parser.parse_args(argv)

    current = canonical_openapi()
    if not args.check:
        SNAPSHOT.parent.mkdir(parents=True, exist_ok=True)
        with SNAPSHOT.open("w", encoding="utf-8", newline="\n") as handle:
            handle.write(current)
        print(f"wrote {SNAPSHOT} ({len(current.encode('utf-8'))} bytes)")
        return 0

    try:
        committed = SNAPSHOT.read_bytes().decode("utf-8")
    except FileNotFoundError:
        print(f"{SNAPSHOT} does not exist; run without --check to create it", file=sys.stderr)
        return 1
    committed = committed.replace("\r\n", "\n")  # a CRLF checkout is not drift
    if committed == current:
        print("OpenAPI snapshot is up to date")
        return 0
    diff = list(
        difflib.unified_diff(
            committed.splitlines(),
            current.splitlines(),
            "docs/api/openapi.json (committed)",
            "generated from code",
            lineterm="",
        )
    )
    print("OpenAPI schema drifted from docs/api/openapi.json:", file=sys.stderr)
    print("\n".join(diff[:DIFF_LINES]), file=sys.stderr)
    if len(diff) > DIFF_LINES:
        print(f"... {len(diff) - DIFF_LINES} more diff lines", file=sys.stderr)
    print(
        "If the change is intended, run `uv run python tools/openapi_snapshot.py` and review "
        "the diff.",
        file=sys.stderr,
    )
    return 1


if __name__ == "__main__":
    sys.exit(main())
