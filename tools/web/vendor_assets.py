"""Vendor the third-party web assets used by the UDCS portal and console.

Re-runnable, stdlib only. The founder approved exactly these downloads:

* htmx.org 2.0.11 (npm tarball, only ``dist/htmx.min.js``)
* @tabler/icons 3.53.0 (npm tarball, only the outline icons listed in ICONS)
* Latin woff2 for Inter 400/500, Space Grotesk 500, JetBrains Mono 400 (fonts.gstatic.com)

Every npm tarball is downloaded into a fresh temporary directory and its sha512 is
checked against ``dist.integrity`` from the registry metadata BEFORE it is opened.
Nothing is extracted to disk: wanted members are read into memory, member paths
containing ``..`` or absolute paths are rejected, and a member larger than
MAX_MEMBER_BYTES is refused before it is read.

Downloads are https only, and a redirect to anything but https is refused.

Every output file listed in VENDORED.md is pinned (PINS, SHA-384 in SRI form). Nothing is
written unless every pinned output matches its pin, so a changed upstream file, a
compromised CDN or a new Google Fonts revision cannot silently replace a vendored asset.
``--update`` prints the new hashes of the outputs that differ (for review and a
deliberate PINS edit) and still writes nothing.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
import sys
import tarfile
import tempfile
import urllib.error
import urllib.request
from collections.abc import Sequence
from pathlib import Path
from urllib.parse import urlsplit

REGISTRY = "https://registry.npmjs.org"
STATIC = Path(__file__).resolve().parents[2] / "web_common/src/udcs_web_common/static"
MAX_BYTES = 8 * 1024 * 1024
MAX_MEMBER_BYTES = 2 * 1024 * 1024  # largest wanted member (htmx.min.js) is ~50 KB
# A generic modern desktop browser UA, only so Google Fonts returns woff2 (no personal data).
BROWSER_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36"
)

# Expected SHA-384 (SRI form) of each output file, as recorded in VENDORED.md.
PINS = {
    "vendor/htmx.min.js": (
        "sha384-2OatzQy1H+Zd/IIrjr1TcuDGqLXeHhbooAyJY1KdQMKnr4LZ22k31GBLdYKHmVjg"
    ),
    "icons.svg": "sha384-EbTDxPHg4sLUd1GwPq2kttiW7MaD1fW0sQoOOloWmVoA7H9Va0McGuGTaYPs8Kn/",
    "fonts/inter-400.woff2": (
        "sha384-tqh0FAOjwwo8QcrfmptsbU/OH9394dupGj2d2zJQ7lFJdE5ouzRr13+2JlwV7vrE"
    ),
    "fonts/inter-500.woff2": (
        "sha384-Gc+Y0nUDn4VNPctUxm7fGeC3IzQQsdpCE/TGf0SWGmMNnKzTF/W9wSUX2A3SjV3o"
    ),
    "fonts/space-grotesk-500.woff2": (
        "sha384-Bg6xtBETlk4OH8G9p8JpunITXrv/s8tntKNJ32QbeDSgfNktSk6PphJamfR70b6a"
    ),
    "fonts/jetbrains-mono-400.woff2": (
        "sha384-/4dCc3INKaFZBsZMku6bd44i8Gr1uXW1GYvdcNjsbHXHh2nGnk9G4RAhHf8hx3GT"
    ),
}

HTMX = ("htmx.org", "2.0.11")
TABLER = ("@tabler/icons", "3.53.0")

ICONS = [
    "home", "folders", "folder-open", "player-play", "player-pause", "list-details",
    "download", "upload", "database", "package", "cpu", "device-desktop", "server",
    "topology-star-3", "user", "users", "user-check", "key", "list-search", "logout",
    "login", "lock", "alert-triangle", "circle-check", "circle-x", "checks", "clock",
    "refresh", "x", "plus", "chevron-right", "chevron-down", "external-link", "copy",
    "eye", "info-circle", "settings", "shield-x", "plug-connected-x", "hourglass",
    "arrow-back-up",
]  # fmt: skip

# (output file name, Google Fonts css2 query, display name)
FONTS = [
    ("inter-400.woff2", "Inter:wght@400", "Inter 400"),
    ("inter-500.woff2", "Inter:wght@500", "Inter 500"),
    ("space-grotesk-500.woff2", "Space+Grotesk:wght@500", "Space Grotesk 500"),
    ("jetbrains-mono-400.woff2", "JetBrains+Mono:wght@400", "JetBrains Mono 400"),
]

OFL_NOTICE = """\
SIL Open Font License, Version 1.1 (notice)

The fonts in static/fonts/ are distributed under the SIL Open Font License 1.1:

  Inter           Copyright 2020 The Inter Project Authors
  Space Grotesk   Copyright 2020 The Space Grotesk Project Authors
  JetBrains Mono  Copyright 2020 The JetBrains Mono Project Authors

They are unmodified Latin-subset woff2 files as served by fonts.gstatic.com. Reserved
font names are not claimed by UDCS. The full licence text is published at
https://openfontlicense.org (SIL OFL 1.1) and in each family's upstream repository.
NOTE: the full licence text was not part of the approved downloads, so only this
notice is stored here; add the verbatim text before external redistribution.
"""


class HttpsOnlyRedirect(urllib.request.HTTPRedirectHandler):
    """Follows a redirect only to another https:// URL. Content is pinned anyway; this
    stops a downgrade to http and a redirect to file:, ftp: or other schemes."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        if urlsplit(newurl).scheme != "https":
            raise urllib.error.HTTPError(
                req.full_url, code, f"refusing non-https redirect to {newurl!r}", headers, fp
            )
        return super().redirect_request(req, fp, code, msg, headers, newurl)


# build_opener replaces the default redirect handler with this subclass.
OPENER = urllib.request.build_opener(HttpsOnlyRedirect)


def _get(url: str, headers: dict[str, str] | None = None) -> bytes:
    if not url.startswith("https://"):
        raise ValueError(f"refusing non-https url: {url}")
    request = urllib.request.Request(url, headers=headers or {})  # noqa: S310  https only
    with OPENER.open(request, timeout=60) as response:
        if not response.geturl().startswith("https://"):
            raise ValueError(f"ended on a non-https url: {response.geturl()}")
        data = response.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError(f"download too large: {url}")
    return data


def _sri384(data: bytes) -> str:
    return "sha384-" + base64.b64encode(hashlib.sha384(data).digest()).decode("ascii")


def _tarball_url(pkg: str, version: str) -> str:
    base = pkg.rsplit("/", 1)[-1]
    return f"{REGISTRY}/{pkg}/-/{base}-{version}.tgz"


def _safe_member_name(name: str) -> str:
    parts = name.replace(chr(92), "/").split("/")
    if name.startswith(("/", chr(92))) or ".." in parts or re.match(r"^[A-Za-z]:", name):
        raise ValueError(f"unsafe tar member path: {name!r}")
    return name


def fetch_npm_members(pkg: str, version: str, wanted: list[str]) -> dict[str, bytes]:
    """Return ``{member: bytes}`` for the wanted ``package/...`` members of a verified tarball."""
    meta = json.loads(_get(f"{REGISTRY}/{pkg.replace('/', '%2F')}/{version}"))
    integrity = meta["dist"]["integrity"]
    algo, _, expected_b64 = integrity.partition("-")
    if algo != "sha512":
        raise ValueError(f"unexpected integrity algorithm: {algo}")
    url = _tarball_url(pkg, version)
    with tempfile.TemporaryDirectory(prefix="udcs-vendor-") as tmp:
        path = Path(tmp) / "package.tgz"
        path.write_bytes(_get(url))
        actual = base64.b64encode(hashlib.sha512(path.read_bytes()).digest()).decode("ascii")
        if actual != expected_b64:
            raise ValueError(f"integrity mismatch for {pkg}@{version}")
        with tarfile.open(path, "r:gz") as tf:
            return read_members(tf, wanted)


def read_members(
    tf: tarfile.TarFile, wanted: list[str], *, max_member: int = MAX_MEMBER_BYTES
) -> dict[str, bytes]:
    """Read the wanted regular-file members into memory. Every member name is checked
    first; a wanted member whose header declares more than `max_member` bytes is refused
    before any of it is read."""
    members = tf.getmembers()
    for member in members:
        _safe_member_name(member.name)
    by_name = {m.name: m for m in members if m.isfile()}
    found: dict[str, bytes] = {}
    for name in wanted:
        member = by_name.get(name)
        if member is None:
            continue
        if member.size > max_member:
            raise ValueError(f"tar member too large: {name} ({member.size} bytes)")
        handle = tf.extractfile(member)
        if handle is not None:
            data = handle.read(max_member + 1)
            if len(data) > max_member:
                raise ValueError(f"tar member larger than its header says: {name}")
            found[name] = data
    return found


def build_sprite(svgs: dict[str, str]) -> str:
    """Combine Tabler outline SVGs into one sprite. No style, script or class attributes."""
    keep = ("fill", "stroke", "stroke-width", "stroke-linecap", "stroke-linejoin")
    out = ['<svg xmlns="http://www.w3.org/2000/svg" aria-hidden="true">']
    for name in sorted(svgs):
        match = re.search(r"<svg\b([^>]*)>(.*)</svg>", svgs[name], re.S)
        if match is None:
            raise ValueError(f"unparseable svg: {name}")
        attrs, inner = match.groups()
        kept = []
        for key in keep:
            m = re.search(rf'(?<![\w-]){key}="([^"]*)"', attrs)
            if m:
                kept.append(f'{key}="{m.group(1)}"')
        # drop the invisible 24x24 bounding path Tabler puts first
        inner = re.sub(r'<path stroke="none" d="M0 0h24v24H0z"\s*(fill="none"\s*)?/>', "", inner)
        inner = re.sub(r"\s+", " ", inner).strip()
        out.append(f'<symbol id="i-{name}" viewBox="0 0 24 24" {" ".join(kept)}>{inner}</symbol>')
    out.append("</svg>")
    sprite = "\n".join(out) + "\n"
    lowered = sprite.lower()
    if "style" in lowered or "<script" in lowered or re.search(r"\son[a-z]+\s*=", lowered):
        raise ValueError("sprite contains style, script or event attributes")
    return sprite


def fetch_fonts() -> dict[str, tuple[bytes, str]]:
    """Return ``{file name: (woff2 bytes, source url)}`` using only the ``/* latin */`` blocks."""
    result: dict[str, tuple[bytes, str]] = {}
    for filename, query, label in FONTS:
        css_url = f"https://fonts.googleapis.com/css2?family={query}&display=swap"
        css = _get(css_url, {"User-Agent": BROWSER_UA}).decode("utf-8")
        block = re.search(r"/\*\s*latin\s*\*/\s*@font-face\s*\{(.*?)\}", css, re.S)
        if block is None:
            raise ValueError(f"no latin block for {label}")
        src = re.search(r"url\((https://fonts\.gstatic\.com/[^)]+\.woff2)\)", block.group(1))
        if src is None:
            raise ValueError(f"no gstatic woff2 url for {label}")
        result[filename] = (_get(src.group(1)), src.group(1))
    return result


def pin_mismatches(files: dict[str, bytes]) -> dict[str, str | None]:
    """{pinned output: its actual SRI hash, or None if it was not produced} for every
    pinned output that does not match PINS."""
    out: dict[str, str | None] = {}
    for name, expected in PINS.items():
        data = files.get(name)
        actual = None if data is None else _sri384(data)
        if actual != expected:
            out[name] = actual
    return out


def apply_outputs(files: dict[str, bytes], static: Path, *, update: bool) -> int:
    """Write `files` (paths relative to `static`) only if every pin matches. Otherwise
    write nothing at all: with `update`, print the new hashes for review (exit 0);
    without it, refuse (exit 1)."""
    mismatched = pin_mismatches(files)
    if mismatched:
        if update:
            print("pins differ; nothing written. New hashes, for review before editing PINS:")
            for name, actual in mismatched.items():
                print(f'    "{name}": "{actual or "<not produced>"}",')
            return 0
        for name, actual in mismatched.items():
            print(
                f"pin mismatch for {name}: expected {PINS[name]}, got {actual}",
                file=sys.stderr,
            )
        print("refusing to write anything; --update prints the new hashes", file=sys.stderr)
        return 1
    for name, data in files.items():
        target = static / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Vendor the portal/console web assets.")
    parser.add_argument(
        "--update",
        action="store_true",
        help="when a pinned output differs, print its new hash (and write nothing)",
    )
    args = parser.parse_args(argv)
    # Everything is collected in memory first; apply_outputs writes all or nothing.
    files: dict[str, bytes] = {}
    rows: list[tuple[str, str, str, str, str, bytes]] = []

    htmx = fetch_npm_members(HTMX[0], HTMX[1], ["package/dist/htmx.min.js", "package/LICENSE"])
    tabler_wanted = [f"package/icons/outline/{n}.svg" for n in ICONS] + ["package/LICENSE"]
    tabler = fetch_npm_members(TABLER[0], TABLER[1], tabler_wanted)

    js = htmx["package/dist/htmx.min.js"]
    files["vendor/htmx.min.js"] = js
    files["vendor/LICENSES/htmx-LICENSE.txt"] = htmx["package/LICENSE"]
    rows.append(("vendor/htmx.min.js", _tarball_url(*HTMX), HTMX[1], "0BSD", "yes", js))

    missing = [n for n in ICONS if f"package/icons/outline/{n}.svg" not in tabler]
    svgs = {
        n: tabler[f"package/icons/outline/{n}.svg"].decode("utf-8")
        for n in ICONS
        if n not in missing
    }
    sprite = build_sprite(svgs).encode("utf-8")
    files["icons.svg"] = sprite
    files["vendor/LICENSES/tabler-icons-LICENSE.txt"] = tabler["package/LICENSE"]
    rows.append(("icons.svg", _tarball_url(*TABLER), TABLER[1], "MIT", "yes", sprite))

    for filename, (data, url) in fetch_fonts().items():
        files[f"fonts/{filename}"] = data
        rows.append(
            (f"fonts/{filename}", url, "Google Fonts latin", "OFL-1.1", "no (not npm)", data)
        )
    files["vendor/LICENSES/OFL-NOTICE.txt"] = OFL_NOTICE.encode("utf-8")

    lines = [
        "# Vendored assets",
        "",
        "Generated by `tools/web/vendor_assets.py`; do not edit by hand. Hashes are SHA-384 in",
        "SRI format of the file as stored here. The npm tarballs were verified against the",
        "registry `dist.integrity` (sha512) before being opened.",
        "",
        "| File | Source URL | Version | Licence | npm integrity verified | SHA-384 |",
        "|---|---|---|---|---|---|",
    ]
    for name, source, version, licence, verified, data in rows:
        lines.append(
            f"| `{name}` | {source} | {version} | {licence} | {verified} | {_sri384(data)} |"
        )
    lines += [
        "",
        "Licence texts: `LICENSES/` (htmx, Tabler Icons, OFL notice).",
        "",
        f"## Icons included in `icons.svg` ({len(svgs)}, Tabler outline {TABLER[1]})",
        "",
        ", ".join(f"`{n}`" for n in sorted(svgs)),
        "",
    ]
    if missing:
        lines += ["Requested but not present in this release: " + ", ".join(missing), ""]
    files["vendor/VENDORED.md"] = "\n".join(lines).encode("utf-8")

    code = apply_outputs(files, STATIC, update=args.update)
    if code != 0 or pin_mismatches(files):
        return code
    for name, _source, _version, _licence, _verified, data in rows:
        print(f"{name}: {len(data)} bytes")
    print(f"icons: {len(svgs)} included, missing: {missing or 'none'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
