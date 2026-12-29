"""The workspace report, dependencies, register and submit (W3 Task 2), plus the pure
workspace module. Upload hostility and cleanup are in test_workspace_upload.py."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from udcs_client.api import Api
from udcs_client.check import check_offline
from udcs_portal.app import TEMPLATES
from udcs_portal.routes import auth, workspace
from udcs_portal.workspace import (
    Limits,
    UploadRefused,
    Workspace,
    name_problem,
    sweep_workspaces,
)
from udcs_web_common.app import create_web_app

BOUNDARY = "----udcsTestBoundary"
CT = f"multipart/form-data; boundary={BOUNDARY}"
SPEC = b"""
[project]
name = "demo"
version = "1.0"

[entry]
script = "main.py"

[files]
include = ["**/*.py"]
"""
H9 = "Running user code is turned off on this deployment"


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
        b = h.Browser(client)
        assert b.signin().status_code == 303
        yield b


def set_user_code(controller, enabled: bool) -> None:
    controller.state.settings = controller.state.settings.model_copy(
        update={"user_code_enabled": enabled}
    )


def body(items: dict[str, bytes | str]) -> bytes:
    out = b""
    for name, content in items.items():
        data = content.encode() if isinstance(content, str) else content
        disposition = f'Content-Disposition: form-data; name="files"; filename="{name}"'
        out += f"--{BOUNDARY}\r\n{disposition}\r\n".encode()
        out += b"\r\n" + data + b"\r\n"
    return out + f"--{BOUNDARY}--\r\n".encode()


def upload(browser, items: dict[str, bytes | str], *, prefix: str = "proj/"):
    page = browser.get("/projects/open")
    token = browser.csrf_from(page)
    named = {prefix + k: v for k, v in items.items()}
    response = browser.post(
        "/projects/open",
        content=body(named),
        headers={"Content-Type": CT, "X-CSRF-Token": token},
    )
    assert response.status_code == 303, response.text[:400]
    return response.headers["location"]


def post(browser, url: str, **data):
    token = browser.csrf_from(browser.get(browser_path(url)))
    return browser.post(url, data={"csrf": token, **data})


def browser_path(url: str) -> str:
    return (
        url.rsplit("/", 1)[0]
        if re.search(r"/(dependencies|register|submit|discard)$", url)
        else url
    )


PROJECT = {"udcs.toml": SPEC, "main.py": "print('hi')\n"}


# -- the pure module ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "name",
    ["a.py", "src/a.py", "données/é.py", "a b/c.py", "a-b_c.d/e.txt", "x" * 100],
)
def test_good_names_pass(name):
    assert name_problem(name) is None


@pytest.mark.parametrize(
    ("name", "fragment"),
    [
        ("", "empty"),
        ("../a", "'..'"),
        ("a/../b", "'..'"),
        ("/a", "absolute"),
        ("C:\\a", "backslash"),
        ("C:a", "drive"),
        ("\\\\h\\s\\a", "backslash"),
        ("a\\b", "backslash"),
        ("a\x00b", "control"),
        ("a\nb", "control"),
        ("a//b", "empty segment"),
        ("a.", "trailing"),
        ("a ", "trailing"),
        ("NUL.txt", "reserved"),
        ("com1", "reserved"),
        ("Lpt9.log", "reserved"),
        ("x" * 241, "longer"),
        ("a/./b", "'.'"),
        ("a?b", "forbidden"),
    ],
)
def test_bad_names_name_their_problem(name, fragment):
    assert fragment in (name_problem(name) or "")


def test_write_stream_enforces_caps(tmp_path):
    ws = Workspace.create(tmp_path, Limits(max_files=2, max_file_bytes=10, max_package_bytes=15))
    assert ws.write_stream("a.py", [b"12345", b"123"]) == 8
    with pytest.raises(UploadRefused, match="larger than"):
        ws.write_stream("b.py", [b"x" * 11])
    ws.delete()
    ws = Workspace.create(tmp_path, Limits(max_files=2, max_file_bytes=10, max_package_bytes=15))
    ws.write_stream("a.py", [b"x" * 10])
    with pytest.raises(UploadRefused, match="in total"):
        ws.write_stream("b.py", [b"x" * 6])
    ws.delete()
    ws = Workspace.create(tmp_path, Limits(max_files=2, max_file_bytes=10, max_package_bytes=15))
    assert ws.write_stream("c.py", []) == 0  # empty files are fine
    ws.write_stream("d.py", [b"1"])
    with pytest.raises(UploadRefused, match="too many files"):
        ws.write_stream("e.py", [b"1"])


def test_a_workspace_is_a_random_128_bit_directory(tmp_path):
    first, second = Workspace.create(tmp_path), Workspace.create(tmp_path)
    assert re.fullmatch(r"[0-9a-f]{32}", first.wid) and first.wid != second.wid
    assert first.root.parent == tmp_path.resolve()


def test_open_refuses_anything_but_a_workspace_name(tmp_path):
    (tmp_path / "plain").mkdir()
    assert Workspace.open(tmp_path, "plain") is None
    assert Workspace.open(tmp_path, "../" + tmp_path.name) is None
    assert Workspace.open(tmp_path, None) is None


def test_sweep_workspaces_by_age(tmp_path):
    old, new = Workspace.create(tmp_path), Workspace.create(tmp_path)
    (tmp_path / "keep-me").mkdir()
    now = datetime.now(UTC)
    assert sweep_workspaces(tmp_path, now) == 0
    assert sweep_workspaces(tmp_path, now + timedelta(minutes=59)) == 0
    assert sweep_workspaces(tmp_path, now + timedelta(hours=1, minutes=1)) == 2
    assert not old.root.exists() and not new.root.exists() and (tmp_path / "keep-me").exists()
    assert sweep_workspaces(tmp_path / "missing", now) == 0


# -- the report ----------------------------------------------------------------------------------


def test_a_good_project_passes_and_is_listed_escaped(browser):
    url = upload(browser, {**PROJECT, "a&b.py": "1"})
    page = browser.get(url)
    assert page.status_code == 200
    assert "passes every check" in page.text
    assert "main.py" in page.text and "a&amp;b.py" in page.text
    assert "demo" in page.text
    assert "Files" in page.text and "Total size" in page.text
    assert H9 in page.text  # user code is off: the submit button is disabled and says why
    assert re.search(r"<button[^>]*disabled[^>]*>Submit", page.text)
    assert "Largest files" in page.text


def test_the_server_path_is_never_shown(browser, portal_settings, tmp_path):
    url = upload(browser, {"main.py": "print(1)"})  # no udcs.toml
    page = browser.get(url)
    assert "udcs.toml" in page.text and "not found" in page.text
    assert str(tmp_path) not in page.text and str(portal_settings.tmp_dir) not in page.text
    assert "/web/" not in page.text.replace("&#34;", "")
    assert re.search(r"<button[^>]*disabled[^>]*>.{0,200}Register", page.text, re.S)


def test_the_deny_list_leaves_secrets_and_caches_out(browser):
    url = upload(
        browser,
        {
            "udcs.toml": SPEC.replace(b'["**/*.py"]', b'["**"]'),
            "main.py": "1",
            ".env": "TOKEN=abc",
            ".git/config": "[core]",
            "__pycache__/main.cpython-312.pyc": b"\0",
            "keys/server.pem": "-----BEGIN CERTIFICATE-----",
        },
    )
    page = browser.get(url)
    assert "passes every check" in page.text
    assert "Left out" in page.text and "secret or cache file" in page.text
    assert ".git/" in page.text and "__pycache__/" in page.text
    listing = page.text.split("All files")[1]
    assert ".env" not in listing and "server.pem" not in listing and "config" not in listing


def test_a_secret_in_a_source_file_is_flagged(browser):
    url = upload(browser, {**PROJECT, "leak.py": "k = '-----BEGIN RSA PRIVATE KEY-----'\n"})
    page = browser.get(url)
    assert "leak.py" in page.text and "looks like it contains a private key" in page.text
    assert "heuristic" in page.text and "passes every check" not in page.text


def test_an_explicit_deny_listed_include_is_a_problem(browser):
    spec = SPEC.replace(b'["**/*.py"]', b'["main.py", ".env"]')
    url = upload(browser, {"udcs.toml": spec, "main.py": "1", ".env": "A=1"})
    page = browser.get(url)
    assert ".env is never packaged" in page.text


def test_an_unknown_key_shows_the_clis_message(browser):
    url = upload(browser, {"udcs.toml": SPEC + b"\n[extra]\nx = 1\n", "main.py": "1"})
    page = browser.get(url)
    assert "extra" in page.text and "Extra inputs are not permitted" in page.text


def test_a_missing_entry_is_a_problem(browser):
    url = upload(browser, {"udcs.toml": SPEC, "other.py": "1"})
    page = browser.get(url)
    assert "entry.script" in page.text and "not among the selected files" in page.text


def test_a_plain_upload_of_base_names_works_without_a_wrapping_folder(browser, h):
    token = browser.csrf_from(browser.get("/projects/open"))
    parts = (
        f'--{BOUNDARY}\r\nContent-Disposition: form-data; name="csrf"\r\n\r\n{token}\r\n'.encode()
        + body(PROJECT)
    )
    response = browser.post("/projects/open", content=parts, headers={"Content-Type": CT})
    assert response.status_code == 303
    assert "passes every check" in browser.get(response.headers["location"]).text


# -- dependencies --------------------------------------------------------------------------------


@pytest.fixture
def environment(controller, h) -> str:
    admin = h.api_client(controller, "admin")
    payload = b"environment:sci-py312:2026.11"
    digest = hashlib.sha256(payload).hexdigest()
    started = admin.post("/blobs/uploads", json={"sha256": digest, "size": len(payload)})
    uid = started.json()["upload_id"]
    if uid is not None:
        from udcs_shared.transfer_http import CHUNK_RAW_SIZE_HEADER, CHUNK_SHA256_HEADER

        admin.put(
            f"/blobs/uploads/{uid}",
            params={"offset": 0},
            content=payload,
            headers={CHUNK_SHA256_HEADER: digest, CHUNK_RAW_SIZE_HEADER: str(len(payload))},
        )
        assert admin.post(f"/blobs/uploads/{uid}/complete").status_code == 200
    made = admin.post(
        "/packages",
        json={
            "schema_version": 1,
            "kind": "environment",
            "name": "sci-py312",
            "version": "2026.11",
            "python": "3.12",
            "platform": "win_amd64",
            "lock": [{"name": "numpy", "version": "2.1.3"}],
            "files": [{"path": "README.txt", "sha256": digest, "size": len(payload)}],
        },
    )
    assert made.status_code == 201, made.text
    env = made.json()["digest"]
    assert admin.post(f"/admin/packages/{env}/approve").status_code == 200
    return env


def read_spec(portal_settings, url: str) -> str:
    wid = url.rsplit("/", 1)[1]
    return (Path(portal_settings.tmp_dir) / wid / "proj" / "udcs.toml").read_text(encoding="utf-8")


def test_dependencies_are_written_with_the_clis_writer_and_rechecked(
    browser, environment, portal_settings
):
    url = upload(browser, PROJECT)
    page = browser.get(url)
    assert "sci-py312" in page.text  # the approved environment is offered
    response = post(
        browser,
        f"{url}/dependencies",
        environment=environment,
        requirements="numpy==2.1.3\n\n",
    )
    assert response.status_code == 303 and response.headers["location"] == url
    text = read_spec(portal_settings, url)
    assert f'digest = "{environment}"' in text and "numpy==2.1.3" in text
    assert "passes every check" in browser.get(url).text


def test_a_pin_missing_from_the_lock_is_the_clis_message(browser, environment):
    url = upload(browser, PROJECT)
    post(browser, f"{url}/dependencies", environment=environment, requirements="numpy==1.0.0")
    page = browser.get(url)
    assert "numpy==1.0.0 is not in it; it provides numpy==2.1.3" in page.text


def test_a_range_pin_is_refused_and_the_file_is_unchanged(browser, environment, portal_settings):
    url = upload(browser, PROJECT)
    before = read_spec(portal_settings, url)
    response = post(
        browser, f"{url}/dependencies", environment=environment, requirements="numpy>=2"
    )
    assert response.status_code == 400
    assert "exact pins" in response.text and "numpy&gt;=2" in response.text
    assert read_spec(portal_settings, url) == before
    wid = url.rsplit("/", 1)[1]
    assert sorted(p.name for p in (Path(portal_settings.tmp_dir) / wid / "proj").iterdir()) == [
        "main.py",
        "udcs.toml",
    ]  # no candidate file is left behind


def test_requirements_need_an_environment(browser):
    url = upload(browser, PROJECT)
    response = post(browser, f"{url}/dependencies", environment="", requirements="numpy==2.1.3")
    assert response.status_code == 400 and "approved environment" in response.text


def test_an_unapproved_environment_digest_is_a_problem(browser):
    url = upload(browser, PROJECT)
    post(browser, f"{url}/dependencies", environment="a" * 64, requirements="")
    page = browser.get(url)
    assert "not an approved environment" in page.text


def test_dependencies_need_a_csrf_token(browser):
    url = upload(browser, PROJECT)
    response = browser.post(f"{url}/dependencies", data={"environment": ""})
    assert response.status_code == 403


# -- register and submit -------------------------------------------------------------------------


def local_digest(portal_settings, url: str) -> str:
    wid = url.rsplit("/", 1)[1]
    report = check_offline(Path(portal_settings.tmp_dir) / wid / "proj")
    assert report.manifest is not None
    return report.manifest.digest()


def test_register_stores_the_package_and_the_digests_agree(browser, controller, h, portal_settings):
    url = upload(browser, PROJECT)
    response = post(browser, f"{url}/register")
    assert response.status_code == 200, response.text[:400]
    digest = local_digest(portal_settings, url)
    assert digest in response.text and "Registered" in response.text
    stored = h.api_client(controller, "ada").get(f"/packages/{digest}")
    assert stored.status_code == 200 and stored.json()["manifest"]["name"] == "demo"
    assert post(browser, f"{url}/register").status_code == 200  # idempotent


def test_a_different_controller_digest_stops_everything(browser, controller, h, monkeypatch):
    url = upload(browser, PROJECT)
    set_user_code(controller, True)
    monkeypatch.setattr(Api, "register", lambda self, manifest: {"digest": "0" * 64})
    submitted: list[dict] = []
    monkeypatch.setattr(Api, "submit", lambda self, body: submitted.append(body) or {"id": "x"})
    for action in ("register", "submit"):
        response = post(browser, f"{url}/{action}")
        assert response.status_code == 502
        assert "The controller computed a different digest" in response.text
    assert submitted == []
    assert jobs_of(h, controller) == []


def jobs_of(h, controller) -> list:
    body = h.api_client(controller, "ada").get("/jobs").json()
    return body if isinstance(body, list) else body.get("items", [])


def test_submit_while_user_code_is_off_shows_the_h9_text_and_creates_no_job(browser, controller, h):
    url = upload(browser, PROJECT)
    response = post(browser, f"{url}/submit")
    assert response.status_code == 200
    assert H9 in response.text and "No job was created" in response.text
    assert jobs_of(h, controller) == []
    # The CLI's notice names `udcs submit`; the portal says it in its own words.
    assert "udcs submit" not in response.text
    assert "Register still works; Submit creates no job." in response.text


def test_submit_with_user_code_on_creates_the_package_job(browser, controller, h, portal_settings):
    set_user_code(controller, True)
    url = upload(browser, PROJECT)
    response = post(browser, f"{url}/submit")
    assert response.status_code == 303, response.text[:400]
    job_id = response.headers["location"].rsplit("/", 1)[1]
    job = h.api_client(controller, "ada").get(f"/jobs/{job_id}").json()
    assert job["package"] == local_digest(portal_settings, url) and job["kind"] == "cpu"


def test_a_failing_check_blocks_register_and_submit(browser, controller, h):
    set_user_code(controller, True)
    url = upload(browser, {"udcs.toml": SPEC, "other.py": "1"})
    for action in ("register", "submit"):
        response = post(browser, f"{url}/{action}")
        assert response.status_code == 400 and "not among the selected files" in response.text
    assert jobs_of(h, controller) == []


def test_register_and_submit_of_another_sessions_workspace_are_404(browser, portal_app, h):
    url = upload(browser, PROJECT)
    other = h.Browser(TestClient(portal_app, base_url=h.PUBLIC, follow_redirects=False))
    other.signin("sam")
    token = other.csrf_from(other.get("/projects/open"))
    for action in ("register", "submit", "dependencies"):
        assert other.post(f"{url}/{action}", data={"csrf": token}).status_code == 404


def test_the_open_page_explains_the_no_javascript_fallback(browser):
    page = browser.get("/projects/open")
    assert "webkitdirectory" in page.text and "only file names" in page.text
    assert "data-folder-upload" in page.text and 'enctype="multipart/form-data"' in page.text
    # the csrf field is the first thing in the form, so a plain post carries it first
    assert page.text.index('name="csrf"') < page.text.index('type="file"')


# -- hardening: device names, structure caps, the edit scratch file -------------------------------


S1, S2, S3, NB = (chr(0xB9), chr(0xB2), chr(0xB3), chr(0xA0))
DEVICE_NAMES = [
    f"COM{S1}", f"com{S2}.txt", f"LPT{S3}", f"lpt{S1}.py", "COM0", "lpt0.txt", "NUL .txt",
    f"nul{NB}.txt", "dir/Nul .txt", "Com5 .x", f"AUX{NB}{NB}",
]  # fmt: skip


@pytest.mark.parametrize("name", DEVICE_NAMES)
def test_extra_windows_device_names_are_refused(name):
    assert name_problem(name)


def test_depth_and_directory_caps(tmp_path):
    ws = Workspace.create(tmp_path / "w", Limits(20, 100, 1000))
    ws.begin("/".join(["d"] * 15) + "/ok.py").close()  # 16 segments
    with pytest.raises(UploadRefused) as deep:
        ws.begin("/".join(["d"] * 16) + "/no.py")  # 17 segments
    assert deep.value.status == 413
    with pytest.raises(UploadRefused) as many:
        ws.begin("a/b/c/d/e/f/g.py")  # 6 new directories on top of 15 existing: over 20
    assert many.value.status == 413 and "folders" in many.value.reason
    ws.delete()


def test_the_edit_never_touches_a_user_file_named_like_the_old_scratch_file(
    browser, environment, portal_settings
):
    mine = "# mine\n"
    url = upload(browser, {**PROJECT, ".udcs-edit.toml": mine, ".udcs-edit.toml.tmp": mine})
    post(browser, f"{url}/dependencies", environment=environment, requirements="numpy==2.1.3")
    wid = url.rsplit("/", 1)[1]
    root = Path(portal_settings.tmp_dir) / wid / "proj"
    assert (root / ".udcs-edit.toml").read_text() == mine
    assert (root / ".udcs-edit.toml.tmp").read_text() == mine
    assert "numpy==2.1.3" in (root / "udcs.toml").read_text(encoding="utf-8")
    assert not (Path(portal_settings.tmp_dir) / f"{wid}.edit").exists()


GPU_PROJECT = {
    **PROJECT,
    "udcs.toml": SPEC.replace(b'version = "1.0"', b'version = "1.0"\nresource_class = "gpu"'),
}


@pytest.mark.parametrize(
    ("project", "form", "expected"),
    [(PROJECT, {}, 256), (GPU_PROJECT, {}, 4096), (GPU_PROJECT, {"memory_mb": "1,024"}, 1024)],
)
def test_submit_sends_the_job_memory(browser, controller, h, project, form, expected):
    """A GPU library does not load in the 256 MiB a catalog job gets."""
    set_user_code(controller, True)
    url = upload(browser, project)
    response = post(browser, f"{url}/submit", **form)
    assert response.status_code == 303, response.text[:400]
    job_id = response.headers["location"].rsplit("/", 1)[1]
    assert h.api_client(controller, "ada").get(f"/jobs/{job_id}").json()["memory_mb"] == expected


@pytest.mark.parametrize("memory", ["8", "5000", "lots"])
def test_a_job_memory_out_of_range_creates_no_job(browser, controller, h, memory):
    set_user_code(controller, True)
    url = upload(browser, GPU_PROJECT)
    response = post(browser, f"{url}/submit", memory_mb=memory)
    assert response.status_code == 400
    assert "Memory must be a whole number from 16 to 4,096 MB." in response.text
    assert jobs_of(h, controller) == []


@pytest.mark.parametrize(("project", "default"), [(PROJECT, "256"), (GPU_PROJECT, "4096")])
def test_the_submit_form_offers_the_job_memory(browser, controller, project, default):
    url = upload(browser, project)
    page = browser.get(url).text
    assert re.search(rf'name="memory_mb"[^>]*value="{default}"', page)


def memory_field(page: str) -> str:
    return re.search(r'<input id="f-memory_mb"[^>]*>', page).group(0)


@pytest.mark.parametrize("enabled", [True, False])
def test_a_refused_submit_keeps_the_typed_memory(browser, controller, h, enabled):
    """Whatever stops the submit (a failing check, or user code being off)."""
    set_user_code(controller, enabled)
    project = {"udcs.toml": GPU_PROJECT["udcs.toml"], "other.py": "1"} if enabled else GPU_PROJECT
    url = upload(browser, project)
    page = post(browser, f"{url}/submit", memory_mb="1024").text
    assert 'value="1024"' in memory_field(page)
    assert jobs_of(h, controller) == []


@pytest.mark.parametrize(
    "memory", ['"><script>x</script>', "4096\x00", "\u0661\u0660\u0662\u0664", "-256"]
)
def test_a_hostile_job_memory_is_refused_and_escaped(browser, controller, h, memory):
    set_user_code(controller, True)
    url = upload(browser, GPU_PROJECT)
    response = post(browser, f"{url}/submit", memory_mb=memory)
    assert response.status_code == 400 and "<script>x" not in response.text
    assert 'aria-invalid="true"' in memory_field(response.text)
    assert jobs_of(h, controller) == []


@pytest.mark.parametrize("size", [5_000, 20_000])
def test_a_huge_job_memory_is_not_echoed(browser, controller, h, size):
    set_user_code(controller, True)
    url = upload(browser, GPU_PROJECT)
    response = post(browser, f"{url}/submit", memory_mb="9" * size)
    assert response.status_code in (400, 413) and "9" * 17 not in response.text
    assert jobs_of(h, controller) == []


def test_submit_needs_a_csrf_token(browser, controller, h):
    set_user_code(controller, True)
    url = upload(browser, GPU_PROJECT)
    for data in ({"memory_mb": "1024"}, {"memory_mb": "1024", "csrf": "wrong"}):
        assert browser.post(f"{url}/submit", data=data).status_code == 403
    assert jobs_of(h, controller) == []


def test_a_blank_job_memory_means_the_default(browser, controller, h):
    set_user_code(controller, True)
    url = upload(browser, GPU_PROJECT)
    response = post(browser, f"{url}/submit", memory_mb="  ")
    assert response.status_code == 303
    assert jobs_of(h, controller)[0]["memory_mb"] == 4096
