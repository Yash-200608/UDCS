"""Asset hashing, safe resolution and vendored-file integrity."""

import base64
import hashlib
import re
from pathlib import Path

import pytest

from udcs_web_common.assets import AssetMap

STATIC = Path(__file__).resolve().parents[1] / "src" / "udcs_web_common" / "static"


def test_asset_urls_are_content_hashed_and_resolve():
    assets = AssetMap.build(STATIC)
    url = assets.url("tokens.css")
    m = re.fullmatch(r"/static/tokens\.([0-9a-f]{8})\.css", url)
    assert m, url
    digest = hashlib.sha256((STATIC / "tokens.css").read_bytes()).hexdigest()[:8]
    assert m.group(1) == digest
    assert assets.resolve(url.removeprefix("/static/")) == STATIC / "tokens.css"
    # nested names keep their directory
    assert assets.url("vendor/htmx.min.js").startswith("/static/vendor/htmx.min.")
    with pytest.raises(KeyError):
        assets.url("nope.css")


def test_resolve_accepts_original_relative_names_but_url_never_returns_them():
    assets = AssetMap.build(STATIC)
    font = next((STATIC / "fonts").glob("*.woff2")).name
    assert assets.resolve(f"fonts/{font}") == STATIC / "fonts" / font
    assert assets.url(f"fonts/{font}") != f"/static/fonts/{font}"


BACKSLASH = chr(92)


@pytest.mark.parametrize(
    "bad",
    [
        "../x",
        "/etc/passwd",
        ".." + BACKSLASH + "x",
        "fonts/../tokens.css",
        "",
        "a/../../x",
        "C:" + BACKSLASH + "Windows",
    ],
)
def test_resolve_rejects_traversal(bad):
    assets = AssetMap.build(STATIC)
    assert assets.resolve(bad) is None


def test_vendored_files_match_recorded_hashes():
    text = (STATIC / "vendor" / "VENDORED.md").read_text(encoding="utf-8")
    rows = re.findall(r"^\|\s*`([^`]+)`\s*\|.*?\|\s*(sha384-[A-Za-z0-9+/=]+)\s*\|\s*$", text, re.M)
    assert len(rows) == 6, rows
    listed = {name for name, _ in rows}
    assert {"vendor/htmx.min.js", "icons.svg"} <= listed
    for name, sri in rows:
        data = (STATIC / name).read_bytes()
        expected = "sha384-" + base64.b64encode(hashlib.sha384(data).digest()).decode()
        assert sri == expected, name
    assert (STATIC / "vendor" / "LICENSES").is_dir()


def test_sprite_has_no_style_or_script():
    sprite = (STATIC / "icons.svg").read_text(encoding="utf-8")
    assert "style" not in sprite.lower()
    assert "<script" not in sprite.lower()
    assert not re.search(r"\son[a-z]+\s*=", sprite, re.I)
    ids = re.findall(r'<symbol id="(i-[a-z0-9-]+)"', sprite)
    assert len(ids) >= 38 and len(ids) == len(set(ids))
    assert "width=" not in sprite.replace("stroke-width=", "")
    assert "class=" not in sprite
