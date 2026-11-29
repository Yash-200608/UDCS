"""Seed a throwaway local controller database for trying the web apps.

Creates var/web-dev/udcs.db (gitignored), migrates it and adds three test accounts:
admin (admin), ada (researcher) and sam (student). Their passwords are generated
here and written to var/web-dev/credentials.json, never printed, so they don't end
up in terminal scrollback or chat logs.

Refuses to touch any database outside var/web-dev.

    uv run python tools/web/dev_seed.py
"""

from __future__ import annotations

import json
import secrets
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DEV = ROOT / "var" / "web-dev"
ACCOUNTS = (
    ("admin", "UDCS Admin", "admin"),
    ("ada", "Ada Lovelace", "researcher"),
    ("sam", "Sam Okafor", "student"),
)


def main() -> int:
    from udcs_controller.auth.permissions import Role
    from udcs_controller.auth.service import UsernameTaken, create_user
    from udcs_controller.database.migrate import upgrade_to_head
    from udcs_controller.database.session import create_db_engine, make_sessionmaker

    DEV.mkdir(parents=True, exist_ok=True)
    url = f"sqlite:///{(DEV / 'udcs.db').as_posix()}"
    engine = create_db_engine(url)
    upgrade_to_head(engine)

    creds_path = DEV / "credentials.json"
    creds = json.loads(creds_path.read_text()) if creds_path.exists() else {}
    with make_sessionmaker(engine)() as db:
        for username, display, role in ACCOUNTS:
            password = creds.get(username) or secrets.token_urlsafe(18)
            try:
                create_user(
                    db, username=username, display_name=display, password=password, role=Role(role)
                )
                db.commit()
                creds[username] = password
            except UsernameTaken:
                db.rollback()
    creds_path.write_text(json.dumps(creds, indent=2))
    print(f"database: {url}")
    print(f"accounts: {', '.join(a[0] for a in ACCOUNTS)} (passwords in {creds_path})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
