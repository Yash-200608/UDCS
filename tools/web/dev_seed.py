"""Seed a throwaway local controller database for trying the web apps.

Creates var/web-dev/udcs.db (gitignored), migrates it and adds three test accounts:
admin (admin), ada (researcher) and sam (student). Their passwords are generated
here and written to var/web-dev/credentials.json, never printed, so they don't end
up in terminal scrollback or chat logs.

Refuses to touch any database outside var/web-dev.

    uv run python tools/web/dev_seed.py
    uv run python tools/web/dev_seed.py --sample-catalogue --controller http://127.0.0.1:8443

--sample-catalogue talks to the running LOCAL dev controller (loopback only) as admin and
registers + approves one sample environment and one sample dataset through the real API.
Safe to repeat: packages that are already approved are skipped.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import secrets
import sys
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[2]
DEV = ROOT / "var" / "web-dev"
ACCOUNTS = (
    ("admin", "UDCS Admin", "admin"),
    ("ada", "Ada Lovelace", "researcher"),
    ("sam", "Sam Okafor", "student"),
)

SAMPLE_ENV_LOCK = (
    ("numpy", "2.1.3"),
    ("scipy", "1.14.1"),
    ("pandas", "2.2.3"),
    ("matplotlib", "3.9.2"),
)
SAMPLE_CSVS = {
    "temperature.csv": ("year,mean_c", "2020,14.9", "2021,14.8", "2022,14.9", "2023,15.2"),
    "rainfall.csv": ("year,total_mm", "2020,812", "2021,790", "2022,768", "2023,801"),
    "stations.csv": ("id,name,lat,lon", "1,North,59.3,18.1", "2,South,55.6,13.0"),
}


def _require_loopback(url: str) -> str:
    parts = urlsplit(url)
    host = parts.hostname or ""
    try:
        loopback = host == "localhost" or ipaddress.ip_address(host).is_loopback
    except ValueError:
        loopback = False
    if parts.scheme not in ("http", "https") or not loopback:
        raise SystemExit("refusing: --controller must be a loopback URL (127.0.0.1 or localhost)")
    return url.rstrip("/")


def seed_catalogue(controller: str) -> int:
    import httpx

    from udcs_client.api import Api
    from udcs_shared.packages import PackageKind
    from udcs_shared.transfer import manifest_from_files
    from udcs_shared.transfer_http import ChunkedUploader

    base = _require_loopback(controller)
    creds_path = DEV / "credentials.json"
    if not creds_path.exists():
        raise SystemExit(f"{creds_path} not found: run dev_seed.py without options first")
    password = json.loads(creds_path.read_text()).get("admin")
    if not password:
        raise SystemExit("no admin password in credentials.json")

    sample_dir = Path(__file__).resolve().parent / "sample_catalogue"
    with (
        tempfile.TemporaryDirectory() as tmp,
        httpx.Client(base_url=base + "/api/v1", timeout=30.0, follow_redirects=False) as http,
    ):
        api = Api(http)
        token = api.login("admin", password)["access_token"]
        http.headers["Authorization"] = f"Bearer {token}"

        csv_dir = Path(tmp)
        for name, rows in SAMPLE_CSVS.items():
            (csv_dir / name).write_bytes(("\n".join(rows) + "\n").encode())
        specs = (
            (
                "sci-py312-sample",
                "2026.11",
                PackageKind.ENVIRONMENT,
                [("README.txt", sample_dir / "README.txt")],
                {
                    "python": "3.12",
                    "platform": "win_amd64",
                    "lock": [{"name": n, "version": v} for n, v in SAMPLE_ENV_LOCK],
                },
            ),
            (
                "climate-sample",
                "1.0",
                PackageKind.DATASET,
                [(n, csv_dir / n) for n in sorted(SAMPLE_CSVS)],
                {},
            ),
        )
        uploader = ChunkedUploader(http, prefix="/blobs")
        for name, version, kind, files, fields in specs:
            manifest, paths = manifest_from_files(
                files, kind=kind, name=name, version=version, **fields
            )
            digest = manifest.digest()
            existing = api.package(digest)
            if existing and existing.get("approved"):
                print(f"{kind.value} {name} {version} [{digest[:12]}]: already approved")
                continue
            for item in manifest.files:
                uploader.upload(paths[item.path], sha256=item.sha256, size=item.size)
            registered = api.register(manifest)
            if registered["digest"] != digest:
                raise SystemExit("the controller registered a different digest")
            response = http.post(f"/admin/packages/{digest}/approve")
            if response.status_code != 200:
                raise SystemExit(f"approve failed: HTTP {response.status_code}")
            print(f"{kind.value} {name} {version} [{digest[:12]}]: registered and approved")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--sample-catalogue", action="store_true")
    parser.add_argument("--controller", default="http://127.0.0.1:8443")
    args = parser.parse_args()
    if args.sample_catalogue:
        return seed_catalogue(args.controller)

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
