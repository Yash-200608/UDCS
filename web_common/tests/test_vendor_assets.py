"""tools/web/vendor_assets.py hardening (finding L6), without any network access:
pins, redirect refusal and the tar member size cap, on local fixtures only."""

from __future__ import annotations

import email.message
import importlib.util
import io
import re
import tarfile
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
STATIC = ROOT / "web_common/src/udcs_web_common/static"


@pytest.fixture(scope="module")
def vendor():
    spec = importlib.util.spec_from_file_location(
        "udcs_vendor_assets", ROOT / "tools/web/vendor_assets.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class _NoNetwork:
    def open(self, *args, **kwargs):
        raise AssertionError("these tests must not download anything")


@pytest.fixture(autouse=True)
def no_network(monkeypatch, vendor):
    """The script's own opener is replaced, so nothing here can reach the internet (the
    one redirect test builds its own opener against a 127.0.0.1 server)."""
    monkeypatch.setattr(vendor, "OPENER", _NoNetwork())
    monkeypatch.setattr(urllib.request, "urlopen", _NoNetwork().open)


# -- pins --------------------------------------------------------------------------------


def test_pins_match_vendored_md_and_the_files_on_disk(vendor):
    text = (STATIC / "vendor/VENDORED.md").read_text(encoding="utf-8")
    rows = dict(
        re.findall(r"^\|\s*`([^`]+)`\s*\|.*?\|\s*(sha384-[A-Za-z0-9+/=]+)\s*\|\s*$", text, re.M)
    )
    assert rows == vendor.PINS
    on_disk = {name: (STATIC / name).read_bytes() for name in vendor.PINS}
    assert vendor.pin_mismatches(on_disk) == {}


def pinned_files() -> dict[str, bytes]:
    from_disk = {
        name: (STATIC / name).read_bytes()
        for name in (
            "vendor/htmx.min.js",
            "icons.svg",
            "fonts/inter-400.woff2",
            "fonts/inter-500.woff2",
            "fonts/space-grotesk-500.woff2",
            "fonts/jetbrains-mono-400.woff2",
        )
    }
    return {**from_disk, "vendor/LICENSES/htmx-LICENSE.txt": b"licence text"}


def test_matching_outputs_are_written(vendor, tmp_path):
    files = pinned_files()
    assert vendor.apply_outputs(files, tmp_path, update=False) == 0
    for name, data in files.items():
        assert (tmp_path / name).read_bytes() == data


def test_a_mismatching_pin_writes_nothing_at_all(vendor, tmp_path, capsys):
    files = pinned_files()
    files["vendor/htmx.min.js"] = b"alert('swapped upstream')"
    assert vendor.apply_outputs(files, tmp_path, update=False) == 1
    assert list(tmp_path.rglob("*")) == []  # not even the matching files
    err = capsys.readouterr().err
    assert "vendor/htmx.min.js" in err and "refusing" in err


def test_update_prints_the_new_hash_and_writes_nothing(vendor, tmp_path, capsys):
    files = pinned_files()
    files["fonts/inter-400.woff2"] = b"new font revision"
    assert vendor.apply_outputs(files, tmp_path, update=True) == 0
    assert list(tmp_path.rglob("*")) == []
    out = capsys.readouterr().out
    assert f'"fonts/inter-400.woff2": "{vendor._sri384(b"new font revision")}"' in out


def test_a_missing_pinned_output_is_a_mismatch(vendor):
    files = pinned_files()
    del files["icons.svg"]
    assert vendor.pin_mismatches(files) == {"icons.svg": None}


def test_main_accepts_update_flag(vendor, monkeypatch):
    seen = {}

    def stop(pkg, version, wanted):
        seen["called"] = True
        raise RuntimeError("stop before any download")

    monkeypatch.setattr(vendor, "fetch_npm_members", stop)
    with pytest.raises(RuntimeError):
        vendor.main(["--update"])
    assert seen == {"called": True}


# -- redirects ---------------------------------------------------------------------------


def _redirect(vendor, newurl: str):
    handler = vendor.HttpsOnlyRedirect()
    request = urllib.request.Request("https://registry.npmjs.org/htmx.org/2.0.11")
    return handler.redirect_request(
        request, io.BytesIO(b""), 302, "Found", email.message.Message(), newurl
    )


@pytest.mark.parametrize(
    "target",
    ["http://registry.npmjs.org/x", "file:///etc/passwd", "ftp://example.test/x", "//x/y"],
)
def test_non_https_redirect_is_refused(vendor, target):
    with pytest.raises(urllib.error.HTTPError, match="non-https redirect"):
        _redirect(vendor, target)


def test_https_redirect_is_followed(vendor):
    followed = _redirect(vendor, "https://registry.npmjs.org/elsewhere")
    assert followed.full_url == "https://registry.npmjs.org/elsewhere"


def test_the_opener_uses_the_https_only_redirect_handler():
    module_spec = importlib.util.spec_from_file_location(
        "udcs_vendor_assets_fresh", ROOT / "tools/web/vendor_assets.py"
    )
    assert module_spec is not None and module_spec.loader is not None
    fresh = importlib.util.module_from_spec(module_spec)
    module_spec.loader.exec_module(fresh)  # its real OPENER (the fixture patched the other)
    redirect_handlers = [
        h for h in fresh.OPENER.handlers if isinstance(h, urllib.request.HTTPRedirectHandler)
    ]
    assert len(redirect_handlers) == 1
    assert isinstance(redirect_handlers[0], fresh.HttpsOnlyRedirect)


def test_redirect_handler_refuses_a_real_downgrade_on_a_local_server(vendor):
    """End to end through urllib on 127.0.0.1 (no external network): a 302 to http://
    is refused instead of followed."""

    class Redirecting(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/start":
                self.send_response(302)
                self.send_header("Location", f"http://127.0.0.1:{self.server.server_port}/end")
                self.end_headers()
            else:
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"followed")

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Redirecting)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), vendor.HttpsOnlyRedirect
        )
        with pytest.raises(urllib.error.HTTPError, match="non-https redirect"):
            opener.open(f"http://127.0.0.1:{server.server_port}/start", timeout=5)
    finally:
        server.shutdown()
        server.server_close()


def test_get_refuses_non_https_urls(vendor):
    with pytest.raises(ValueError, match="non-https"):
        vendor._get("http://registry.npmjs.org/htmx.org")


# -- tar members -------------------------------------------------------------------------


def make_tar(members: dict[str, bytes]) -> io.BytesIO:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as tf:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    buffer.seek(0)
    return buffer


def test_wanted_members_are_read(vendor):
    with tarfile.open(fileobj=make_tar({"package/a.js": b"aaa", "package/b": b"b"})) as tf:
        assert vendor.read_members(tf, ["package/a.js", "package/missing"]) == {
            "package/a.js": b"aaa"
        }


def test_oversized_member_is_refused_before_it_is_read(vendor, monkeypatch):
    archive = make_tar({"package/big.js": b"x" * 5000, "package/ok.js": b"ok"})
    with tarfile.open(fileobj=archive) as tf:
        opened = []
        real = tf.extractfile

        def tracking(member):
            opened.append(getattr(member, "name", member))
            return real(member)

        monkeypatch.setattr(tf, "extractfile", tracking)
        with pytest.raises(ValueError, match="too large"):
            vendor.read_members(tf, ["package/big.js"], max_member=4096)
        assert opened == []


def test_default_member_cap(vendor):
    assert vendor.MAX_MEMBER_BYTES <= vendor.MAX_BYTES


@pytest.mark.parametrize("name", ["../evil.js", "/abs.js", "package/../../x", "C:/x.js"])
def test_unsafe_member_names_are_refused(vendor, name):
    with tarfile.open(fileobj=make_tar({name: b"x"})) as tf:
        with pytest.raises(ValueError, match="unsafe"):
            vendor.read_members(tf, [name])
