"""Folder upload (W3 Task 2, review focus 1, 2 and 4): hostile names, caps hit halfway,
CSRF before any write, replacement and cleanup. SECURITY-CRITICAL.

Bodies are built by hand (raw bytes) so a test controls every byte of the multipart
headers: httpx would percent-escape a NUL or a quote in a file name.
"""

from __future__ import annotations

import json
import os
import threading
from collections.abc import Iterator
from datetime import timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from udcs_portal.app import TEMPLATES
from udcs_portal.routes import auth, workspace
from udcs_web_common.app import create_web_app, sweep

BOUNDARY = "----udcsTestBoundary"
CT = f"multipart/form-data; boundary={BOUNDARY}"


@pytest.fixture
def portal_app(portal_settings, http_factory, clock):
    return create_web_app(
        portal_settings,
        name="UDCS",
        routers=[auth.router, workspace.router],
        template_dirs=[TEMPLATES],
        http_factory=http_factory,
        clock=clock,
        csrf_failure=auth.csrf_failure,
    )


@pytest.fixture
def browser(portal_app, h) -> Iterator:
    with TestClient(portal_app, base_url=h.PUBLIC, follow_redirects=False) as client:
        yield h.Browser(client)


def set_policy(controller, **limits) -> None:
    controller.state.settings = controller.state.settings.model_copy(
        update={"package_policy_json": json.dumps(limits)}
    )


def raw(parts: list[tuple[str, str | bytes | None, bytes]]) -> bytes:
    """parts: (field name, file name or None for a plain field, content)."""
    out = b""
    for name, filename, content in parts:
        out += f"--{BOUNDARY}\r\n".encode()
        disposition = f'Content-Disposition: form-data; name="{name}"'
        if filename is not None:
            raw_name = filename if isinstance(filename, bytes) else filename.encode()
            out += disposition.encode() + b'; filename="' + raw_name + b'"\r\n'
            out += b"Content-Type: application/octet-stream\r\n"
        else:
            out += disposition.encode() + b"\r\n"
        out += b"\r\n" + content + b"\r\n"
    return out + f"--{BOUNDARY}--\r\n".encode()


def files(*items: tuple[str | bytes, bytes]) -> list[tuple[str, str | bytes | None, bytes]]:
    return [("files", name, data) for name, data in items]


def page_token(browser) -> str:
    return browser.csrf_from(browser.get("/projects/open"))


def js_upload(browser, parts, token: str | None = None):
    """The JavaScript path: token in the X-CSRF-Token header, name = relative path."""
    headers = {"Content-Type": CT}
    headers["X-CSRF-Token"] = token if token is not None else page_token(browser)
    return browser.post("/projects/open", content=raw(parts), headers=headers)


def plain_upload(browser, parts, token: str | None = None, *, token_first: bool = True):
    """The no-JavaScript path: the csrf field is the first multipart part."""
    csrf = [("csrf", None, (token if token is not None else page_token(browser)).encode())]
    body = csrf + parts if token_first else parts + csrf
    return browser.post("/projects/open", content=raw(body), headers={"Content-Type": CT})


UPLOADS = {"js": js_upload, "plain": plain_upload}
GOOD = files(("main.py", b"print(1)\n"))


def tree(root: Path) -> set[str]:
    return {p.relative_to(root).as_posix() for p in root.rglob("*")}


def outside(tmp_path: Path, web: Path) -> set[str]:
    """Everything under tmp_path except the workspace root and the controller's database."""
    return {p for p in tree(tmp_path) if not p.startswith(web.name) and not p.startswith("udcs.db")}


def workspaces(web: Path) -> list[str]:
    return sorted(p.name for p in web.iterdir()) if web.exists() else []


@pytest.fixture
def signed_in(browser):
    assert browser.signin().status_code == 303
    return browser


HOSTILE = [
    "../evil.py",
    "a/../../b.py",
    "/etc/x",
    "C:\\x",
    "C:x",
    "\\\\srv\\s\\x",
    "back\\slash.py",
    "",
    b"x\x00.py",
    "x.py.",
    "x.py ",
    "CON.txt",
    "con",
    "dir/",
    "a//b.py",
    "./a.py",
    "dir/NUL",
    "proj/aux.txt",
    "a:stream.py",
    "x" * 300,
]


@pytest.mark.parametrize("mode", UPLOADS)
@pytest.mark.parametrize("name", HOSTILE, ids=lambda n: repr(n)[:30])
def test_hostile_names_are_refused_and_nothing_is_written(
    signed_in, portal_settings, tmp_path, mode, name
):
    web = Path(portal_settings.tmp_dir)
    before = outside(tmp_path, web)
    parts = files(("ok.py", b"1"), (name, b"print('x')"))
    response = UPLOADS[mode](signed_in, parts)
    assert response.status_code == 400, response.text[:300]
    assert "not allowed" in response.text
    assert workspaces(web) == []  # the partial workspace is gone
    assert outside(tmp_path, web) == before
    assert not (tmp_path / "evil.py").exists() and not (tmp_path.parent / "evil.py").exists()


@pytest.mark.parametrize("mode", UPLOADS)
def test_the_message_names_the_problem_and_escapes_the_name(signed_in, mode):
    response = UPLOADS[mode](signed_in, files(("a&b.py.", b"1")))
    assert response.status_code == 400
    assert "a&amp;b.py." in response.text and "trailing dot" in response.text
    response = UPLOADS[mode](signed_in, files(("<script>.py", b"1")))
    assert response.status_code == 400
    assert "<script>" not in response.text  # escaped by the template


@pytest.mark.parametrize("mode", UPLOADS)
@pytest.mark.parametrize(
    "names",
    [
        ("a.py", "A.py"),
        ("proj/Main.py", "proj/main.py"),
        ("a", "a/b.py"),
        ("a/b.py", "a"),
        ("A/b.py", "a"),
        ("same.py", "same.py"),
    ],
    ids=str,
)
def test_collisions_are_refused(signed_in, portal_settings, mode, names):
    parts = files(*[(name, b"1") for name in names])
    response = UPLOADS[mode](signed_in, parts)
    assert response.status_code == 400
    assert workspaces(Path(portal_settings.tmp_dir)) == []


@pytest.mark.parametrize("mode", UPLOADS)
def test_a_good_upload_is_stored_inside_one_workspace(signed_in, portal_settings, mode):
    parts = files(("proj/udcs.toml", b"x"), ("proj/sub/main.py", b"print(1)"))
    response = UPLOADS[mode](signed_in, parts)
    assert response.status_code == 303
    wid = response.headers["location"].rsplit("/", 1)[1]
    web = Path(portal_settings.tmp_dir)
    assert workspaces(web) == [wid] and len(wid) == 32
    assert (web / wid / "proj" / "sub" / "main.py").read_bytes() == b"print(1)"


# -- caps, hit halfway through ---------------------------------------------------------------


def test_too_many_files_aborts_and_cleans(signed_in, controller, portal_settings):
    set_policy(controller, max_files=3)
    parts = files(*[(f"f{i}.py", b"1") for i in range(4)])
    response = js_upload(signed_in, parts)
    assert response.status_code == 413
    assert "too many files" in response.text
    assert workspaces(Path(portal_settings.tmp_dir)) == []


def test_one_file_over_the_per_file_cap_aborts_before_the_rest(
    signed_in, controller, portal_settings
):
    set_policy(controller, max_file_bytes=1000)
    # The oversize file comes first; the name after it is hostile but must never be seen.
    parts = files(("ok.py", b"1"), ("big.py", b"x" * 2000), ("../evil.py", b"1"))
    response = js_upload(signed_in, parts)
    assert response.status_code == 413
    assert "larger than" in response.text and "not allowed" not in response.text
    assert workspaces(Path(portal_settings.tmp_dir)) == []


def test_total_over_the_package_cap_aborts(signed_in, controller, portal_settings):
    set_policy(controller, max_file_bytes=1000, max_package_bytes=1500)
    parts = files(*[(f"f{i}.py", b"x" * 600) for i in range(3)])
    response = plain_upload(signed_in, parts)
    assert response.status_code == 413
    assert "in total" in response.text
    assert workspaces(Path(portal_settings.tmp_dir)) == []


def test_a_declared_length_over_the_budget_is_refused_up_front(
    signed_in, controller, portal_settings
):
    set_policy(controller, max_file_bytes=1000, max_package_bytes=1000, max_files=2)
    token = page_token(signed_in)
    body = raw(files(("a.py", b"x" * 300_000)))
    response = signed_in.post(
        "/projects/open", content=body, headers={"Content-Type": CT, "X-CSRF-Token": token}
    )
    assert response.status_code == 413
    assert workspaces(Path(portal_settings.tmp_dir)) == []


def test_a_refused_upload_leaves_the_existing_workspace_usable(
    signed_in, controller, portal_settings
):
    first = js_upload(signed_in, files(("main.py", b"1")))
    wid = first.headers["location"].rsplit("/", 1)[1]
    set_policy(controller, max_file_bytes=1000)
    assert js_upload(signed_in, files(("big.py", b"x" * 2000))).status_code == 413
    assert workspaces(Path(portal_settings.tmp_dir)) == [wid]
    assert signed_in.get(f"/projects/w/{wid}").status_code == 200


def test_malformed_multipart_is_refused_and_cleaned(signed_in, portal_settings):
    token = page_token(signed_in)
    body = raw(files(("a.py", b"1")))[:-30] + b"garbage"
    response = signed_in.post(
        "/projects/open", content=body, headers={"Content-Type": CT, "X-CSRF-Token": token}
    )
    assert response.status_code == 400
    assert workspaces(Path(portal_settings.tmp_dir)) == []


@pytest.mark.parametrize(
    "disposition",
    [
        b'form-data; name="files"; filename="a.py"; filename="b.py"',
        b"form-data; name=\"files\"; filename*=UTF-8''a.py",
        b"form-data; name=files; filename=a.py",
        b'attachment; name="files"; filename="a.py"',
    ],
)
def test_odd_content_disposition_headers_are_refused(signed_in, portal_settings, disposition):
    token = page_token(signed_in)
    body = (
        f"--{BOUNDARY}\r\nContent-Disposition: ".encode()
        + disposition
        + f"\r\n\r\nx\r\n--{BOUNDARY}--\r\n".encode()
    )
    response = signed_in.post(
        "/projects/open", content=body, headers={"Content-Type": CT, "X-CSRF-Token": token}
    )
    assert response.status_code == 400
    assert workspaces(Path(portal_settings.tmp_dir)) == []


def test_non_utf8_names_are_refused(signed_in, portal_settings):
    response = js_upload(signed_in, files((b"\xff\xfe.py", b"1")))
    assert response.status_code == 400
    assert workspaces(Path(portal_settings.tmp_dir)) == []


def test_non_ascii_names_that_are_valid_are_kept(signed_in, portal_settings):
    response = js_upload(signed_in, files(("proj/données.py", b"1")))
    assert response.status_code == 303


# -- CSRF ------------------------------------------------------------------------------------


def test_no_token_writes_nothing(signed_in, portal_settings):
    response = signed_in.post("/projects/open", content=raw(GOOD), headers={"Content-Type": CT})
    assert response.status_code == 403
    assert workspaces(Path(portal_settings.tmp_dir)) == []


def test_wrong_header_token_is_refused(signed_in, portal_settings):
    assert js_upload(signed_in, GOOD, token="wrong").status_code == 403
    assert workspaces(Path(portal_settings.tmp_dir)) == []


def test_wrong_field_token_is_refused_before_any_file(signed_in, portal_settings):
    assert plain_upload(signed_in, GOOD, token="wrong").status_code == 403
    assert workspaces(Path(portal_settings.tmp_dir)) == []


def test_token_field_after_the_files_is_too_late(signed_in, portal_settings, monkeypatch):
    created: list[str] = []
    real = workspace.Workspace.begin

    def spy(self, name):
        created.append(name)
        return real(self, name)

    monkeypatch.setattr(workspace.Workspace, "begin", spy)
    response = plain_upload(signed_in, GOOD, token_first=False)
    assert response.status_code == 403
    assert created == []  # no file was ever opened
    assert workspaces(Path(portal_settings.tmp_dir)) == []


def test_a_foreign_origin_is_refused(signed_in, portal_settings):
    token = page_token(signed_in)
    response = signed_in.post(
        "/projects/open",
        content=raw(GOOD),
        headers={"Content-Type": CT, "X-CSRF-Token": token, "Origin": "https://evil.test"},
    )
    assert response.status_code == 403
    assert workspaces(Path(portal_settings.tmp_dir)) == []


def test_signed_out_is_sent_to_sign_in(browser, portal_settings):
    response = browser.post(
        "/projects/open", content=raw(GOOD), headers={"Content-Type": CT, "X-CSRF-Token": "x"}
    )
    assert response.status_code in (303, 403)
    assert workspaces(Path(portal_settings.tmp_dir)) == []


# -- one workspace per session, replacement, cleanup -------------------------------------------


def test_a_second_upload_replaces_the_first(signed_in, portal_settings):
    first = js_upload(signed_in, files(("one.py", b"1")))
    wid1 = first.headers["location"].rsplit("/", 1)[1]
    second = plain_upload(signed_in, files(("two.py", b"2")))
    wid2 = second.headers["location"].rsplit("/", 1)[1]
    web = Path(portal_settings.tmp_dir)
    assert wid1 != wid2 and workspaces(web) == [wid2]
    assert tree(web / wid2) == {"two.py"}  # no mixing of files
    assert signed_in.get(f"/projects/w/{wid1}").status_code == 404
    assert signed_in.get(f"/projects/w/{wid2}").status_code == 200


def test_another_session_cannot_open_a_workspace(signed_in, portal_app, h):
    wid = js_upload(signed_in, GOOD).headers["location"].rsplit("/", 1)[1]
    other = h.Browser(TestClient(portal_app, base_url=h.PUBLIC, follow_redirects=False))
    assert other.signin("sam").status_code == 303
    assert other.get(f"/projects/w/{wid}").status_code == 404
    assert other.post(f"/projects/w/{wid}/discard", data={"csrf": "x"}).status_code in (403, 404)
    assert signed_in.get(f"/projects/w/{wid}").status_code == 200


def test_the_same_user_in_another_session_cannot_either(signed_in, portal_app, h):
    wid = js_upload(signed_in, GOOD).headers["location"].rsplit("/", 1)[1]
    other = h.Browser(TestClient(portal_app, base_url=h.PUBLIC, follow_redirects=False))
    assert other.signin("ada").status_code == 303
    assert other.get(f"/projects/w/{wid}").status_code == 404


@pytest.mark.parametrize("wid", ["../x", "..%2F..", "a" * 32, "0" * 31, "g" * 32])
def test_a_bad_wid_is_a_404(signed_in, wid):
    assert signed_in.get(f"/projects/w/{wid}").status_code in (404,)


def test_sign_out_deletes_the_workspace(signed_in, portal_settings):
    wid = js_upload(signed_in, GOOD).headers["location"].rsplit("/", 1)[1]
    token = page_token(signed_in)
    assert signed_in.post("/signout", data={"csrf": token}).status_code == 303
    assert not (Path(portal_settings.tmp_dir) / wid).exists()


def test_idle_sweep_deletes_the_workspace(signed_in, portal_app, portal_settings, clock):
    wid = js_upload(signed_in, GOOD).headers["location"].rsplit("/", 1)[1]
    clock.advance(minutes=31)
    assert sweep(portal_app, clock()) == 1
    assert not (Path(portal_settings.tmp_dir) / wid).exists()


def test_the_ttl_sweep_removes_old_orphans_only(signed_in, portal_app, portal_settings, clock):
    web = Path(portal_settings.tmp_dir)
    wid = js_upload(signed_in, GOOD).headers["location"].rsplit("/", 1)[1]
    orphan = web / ("ab" * 16)
    orphan.mkdir()
    stranger = web / "not-a-workspace"
    stranger.mkdir()
    old = (clock() - timedelta(hours=2)).timestamp()
    os.utime(orphan, (old, old))
    os.utime(stranger, (old, old))
    sweep(portal_app, clock())
    assert not orphan.exists()  # an orphan past the TTL goes
    assert stranger.exists()  # anything that is not a workspace name is left alone
    assert (web / wid).exists()  # the live one is younger than an hour on this clock


def test_the_live_workspace_expires_after_an_hour(signed_in, portal_app, portal_settings, clock):
    web = Path(portal_settings.tmp_dir)
    wid = js_upload(signed_in, GOOD).headers["location"].rsplit("/", 1)[1]
    old = (clock() - timedelta(hours=1, minutes=1)).timestamp()
    os.utime(web / wid, (old, old))
    sweep(portal_app, clock())
    assert not (web / wid).exists()


def test_discard_deletes_it(signed_in, portal_settings):
    wid = js_upload(signed_in, GOOD).headers["location"].rsplit("/", 1)[1]
    response = signed_in.post(f"/projects/w/{wid}/discard", data={"csrf": page_token(signed_in)})
    assert response.status_code == 303
    assert workspaces(Path(portal_settings.tmp_dir)) == []
    assert signed_in.get(f"/projects/w/{wid}").status_code == 404


def test_shutdown_removes_every_workspace(portal_app, portal_settings, h):
    with TestClient(portal_app, base_url=h.PUBLIC, follow_redirects=False) as client:
        b = h.Browser(client)
        assert b.signin().status_code == 303
        js_upload(b, GOOD)
        assert workspaces(Path(portal_settings.tmp_dir))
    assert workspaces(Path(portal_settings.tmp_dir)) == []


def test_too_many_concurrent_uploads_get_a_503(signed_in, portal_app, portal_settings):
    slots = threading.BoundedSemaphore(1)
    portal_app.state.upload_slots = slots
    assert slots.acquire(blocking=False)
    response = js_upload(signed_in, GOOD)
    assert response.status_code == 503
    assert "Too many uploads right now, try again shortly" in response.text
    slots.release()
    assert js_upload(signed_in, GOOD).status_code == 303  # and the slot is released after


def test_the_slot_is_released_after_a_refusal(signed_in, portal_app):
    for _ in range(10):  # more refusals than max_concurrent_transfers (4)
        assert js_upload(signed_in, files(("../x", b"1"))).status_code == 400
    assert js_upload(signed_in, GOOD).status_code == 303


def test_low_disk_space_refuses_before_writing(signed_in, portal_settings, monkeypatch):
    import shutil
    from collections import namedtuple

    usage = namedtuple("usage", "total used free")
    monkeypatch.setattr(shutil, "disk_usage", lambda path: usage(10, 10, 1))
    response = js_upload(signed_in, GOOD)
    assert response.status_code == 503 and "free disk space" in response.text
    assert workspaces(Path(portal_settings.tmp_dir)) == []


def test_symlinks_and_existing_files_are_never_followed_or_overwritten(tmp_path):
    from udcs_portal.workspace import UploadRefused, Workspace

    ws = Workspace.create(tmp_path / "web")
    outside_file = tmp_path / "victim.txt"
    outside_file.write_text("keep")
    try:
        os.symlink(outside_file, ws.root / "link.py")
    except (OSError, NotImplementedError):
        pytest.skip("symlinks need privileges on this machine")
    with pytest.raises(UploadRefused):
        ws.begin("link.py")  # O_EXCL: an existing name, even a link, is never opened
    assert outside_file.read_text() == "keep"
    ws.delete()
    assert outside_file.exists()  # deleting a workspace removes the link, not its target


def test_an_existing_file_is_never_overwritten(tmp_path):
    from udcs_portal.workspace import UploadRefused, Workspace

    ws = Workspace.create(tmp_path / "web")
    (ws.root / "x.py").write_text("old")
    with pytest.raises(UploadRefused):
        ws.begin("x.py")
    assert (ws.root / "x.py").read_text() == "old"


# -- hardening: event loop, structure, per-session and per-user limits, reservations ----------


def test_filesystem_work_runs_off_the_event_loop(signed_in, monkeypatch):
    seen: dict[str, int] = {}
    main = threading.get_ident()
    from udcs_portal.workspace import Workspace

    original_begin, original_delete = Workspace.begin, Workspace.delete

    def begin(self, name):
        seen["begin"] = threading.get_ident()
        return original_begin(self, name)

    def delete(self):
        seen["delete"] = threading.get_ident()
        return original_delete(self)

    monkeypatch.setattr(Workspace, "begin", begin)
    monkeypatch.setattr(Workspace, "delete", delete)
    assert js_upload(signed_in, GOOD).status_code == 303
    assert js_upload(signed_in, files(("../x", b"1"))).status_code == 400
    assert seen["begin"] != main and seen["delete"] != main
    loop_thread = {}

    async def probe():
        loop_thread["id"] = threading.get_ident()

    signed_in.client.portal.call(probe)
    assert seen["begin"] != loop_thread["id"] and seen["delete"] != loop_thread["id"]


def test_a_nested_directory_flood_does_not_stall_other_requests(signed_in, portal_app, h):
    deep = "/".join(f"d{i}" for i in range(15))
    items = [(f"{deep}/f{i}.py", b"") for i in range(1500)]
    body = raw(files(*items))
    token = page_token(signed_in)
    done = {}

    def hostile():
        with TestClient(portal_app, base_url=h.PUBLIC, follow_redirects=False) as other:
            browser = h.Browser(other)
            browser.signin()
            done["status"] = browser.post(
                "/projects/open",
                content=body,
                headers={
                    "Content-Type": CT,
                    "X-CSRF-Token": browser.csrf_from(browser.get("/projects/open")),
                },
            ).status_code

    thread = threading.Thread(target=hostile)
    thread.start()
    slowest = 0.0
    import time

    while thread.is_alive():
        start = time.monotonic()
        signed_in.get("/projects/open")
        slowest = max(slowest, time.monotonic() - start)
    thread.join()
    assert token and slowest < 1.0, slowest


def test_depth_17_and_too_many_directories_are_413(signed_in, controller):
    assert js_upload(signed_in, files(("/".join(["d"] * 17) + "/f.py", b"1"))).status_code == 413
    set_policy(controller, max_files=3)
    names = (("a/1.py", b"1"), ("b/2.py", b"1"), ("c/d/3.py", b"1"))
    assert js_upload(signed_in, files(*names)).status_code == 413


def test_a_second_upload_from_the_same_session_is_a_429(signed_in, portal_app):
    # Hold the session's slot as an in-progress upload would.
    sid = next(iter(portal_app.state.store._sessions))
    from udcs_portal.routes import workspace as route

    with route.router_lock:
        portal_app.state.uploads_active = {sid}
    response = js_upload(signed_in, GOOD)
    assert response.status_code == 429 and "already have an upload in progress" in response.text
    portal_app.state.uploads_active = set()
    assert js_upload(signed_in, GOOD).status_code == 303
    assert js_upload(signed_in, GOOD).status_code == 303  # released after each upload


def run_stream(chunks, **kwargs):
    import asyncio

    from udcs_portal.routes.workspace import _timed_stream

    async def source():
        for delay, chunk in chunks:
            await asyncio.sleep(delay)
            yield chunk

    async def drain():
        return [c async for c in _timed_stream(source(), **kwargs)]

    return asyncio.run(drain())


def test_an_idle_gap_stops_the_upload_with_408():
    from udcs_portal.workspace import UploadRefused

    assert run_stream([(0, b"a"), (0.01, b"b")], idle=0.5, deadline=5) == [b"a", b"b"]
    with pytest.raises(UploadRefused) as stalled:
        run_stream([(0, b"a"), (0.5, b"b")], idle=0.05, deadline=5)
    assert stalled.value.status == 408 and "too slow" in stalled.value.reason


def test_the_overall_deadline_stops_a_trickle_with_408():
    from udcs_portal.workspace import UploadRefused

    with pytest.raises(UploadRefused) as slow:
        run_stream([(0.04, b"x")] * 20, idle=0.5, deadline=0.2)
    assert slow.value.status == 408


def test_reservations_prevent_oversubscription(tmp_path, monkeypatch):
    import shutil
    from collections import namedtuple

    from udcs_portal import workspace as ws

    usage = namedtuple("usage", "total used free")
    monkeypatch.setattr(shutil, "disk_usage", lambda path: usage(0, 0, 1000))
    limits = ws.Limits(10, 100, 500)
    first = ws.reserve_space(tmp_path, limits, 400)  # needs 800 of 1000 free
    try:
        with pytest.raises(ws.UploadRefused) as second:
            ws.reserve_space(tmp_path, limits, 400)  # 1000 - 400 < 800
        assert second.value.status == 503
    finally:
        ws.release_space(first)
    ws.release_space(ws.reserve_space(tmp_path, limits, 400))  # fits again once released


def test_a_declared_length_is_capped_at_the_package_limit(tmp_path, monkeypatch):
    import shutil
    from collections import namedtuple

    from udcs_portal import workspace as ws

    usage = namedtuple("usage", "total used free")
    monkeypatch.setattr(shutil, "disk_usage", lambda path: usage(0, 0, 900))
    amount = ws.reserve_space(tmp_path, ws.Limits(10, 100, 400), 10**12)
    assert amount == 400
    ws.release_space(amount)


def test_the_per_user_byte_cap_spans_sessions(signed_in, portal_app, portal_settings, h):
    portal_app.state.settings = portal_app.state.settings.model_copy(
        update={"workspace_bytes_per_user": 2000}
    )
    assert js_upload(signed_in, files(("a.py", b"x" * 1000))).status_code == 303
    with TestClient(portal_app, base_url=h.PUBLIC, follow_redirects=False) as other:
        second = h.Browser(other)
        assert second.signin().status_code == 303  # same user, another session
        response = js_upload(second, files(("b.py", b"x" * 1200)))
        assert response.status_code == 413 and "too many uploaded files" in response.text
        assert js_upload(second, files(("b.py", b"x" * 100))).status_code == 303


def test_a_session_that_ended_mid_upload_leaves_no_workspace(
    signed_in, portal_app, portal_settings, monkeypatch
):
    from udcs_portal.routes import workspace as route

    calls = []

    def live(request, session):
        calls.append(1)
        return len(calls) <= 1  # alive while streaming, gone by the time it is stored

    monkeypatch.setattr(route, "_session_live", live)
    response = js_upload(signed_in, GOOD)
    assert response.status_code == 409 and "session ended" in response.text
    assert workspaces(Path(portal_settings.tmp_dir)) == []


def test_a_session_gone_from_the_store_aborts_the_upload(signed_in, portal_app, portal_settings):
    token = page_token(signed_in)
    for sid in list(portal_app.state.store._sessions):
        portal_app.state.store.drop(sid)
    response = signed_in.post(
        "/projects/open", content=raw(GOOD), headers={"Content-Type": CT, "X-CSRF-Token": token}
    )
    assert response.status_code != 303
    assert workspaces(Path(portal_settings.tmp_dir)) == []


def test_replacing_a_workspace_is_not_counted_against_the_user_cap(signed_in, portal_app):
    portal_app.state.settings = portal_app.state.settings.model_copy(
        update={"workspace_bytes_per_user": 2000}
    )
    assert js_upload(signed_in, files(("a.py", b"x" * 1000))).status_code == 303
    assert js_upload(signed_in, files(("c.py", b"x" * 1100))).status_code == 303
