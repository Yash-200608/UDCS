"""Writing Python in the browser: create, edit, submit, and back from a job to its code."""

from __future__ import annotations

import hashlib
import html
import os
import re
import tomllib
from datetime import UTC, datetime, timedelta
from html.parser import HTMLParser
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from udcs_portal.routes import workspace as routes
from udcs_portal.viewmodels.starter import STARTER
from udcs_shared.packages import CHUNK_RAW_SIZE_HEADER, CHUNK_SHA256_HEADER

OFF = "Running your own code is turned off on this deployment"
CODE = "print('hi')\n"
HOSTILE = "</textarea><script>alert(1)</script>{{ 7*7 }}\nprint('<b>&amp;')\n"


@pytest.fixture
def ada(browser):
    assert browser.signin().status_code == 303
    return browser


@pytest.fixture
def user_code(controller):
    controller.state.settings = controller.state.settings.model_copy(
        update={"user_code_enabled": True}
    )


def token(browser) -> str:
    return browser.csrf_from(browser.get("/projects/write"))


def write(browser, **fields):
    data = {"csrf": token(browser), "name": "demo", "code": CODE, "resource_class": "gpu"}
    return browser.post("/projects/write", data={**data, **fields})


def created(browser, **fields) -> str:
    response = write(browser, **fields)
    assert response.status_code == 303, response.text[:3000]
    return response.headers["location"]


def save(browser, url: str, code: str, **fields):
    return browser.post(f"{url}/code", data={"csrf": token(browser), "code": code, **fields})


def folder(portal_settings, url: str) -> Path:
    return Path(portal_settings.tmp_dir) / url.rsplit("/", 1)[1]


def workspaces(portal_settings) -> list[str]:
    base = Path(portal_settings.tmp_dir)
    names = (p.name for p in base.iterdir()) if base.exists() else ()
    return sorted(n for n in names if n != "downloads")


def jobs_of(h, controller) -> list:
    return h.api_client(controller, "ada").get("/jobs").json()


def shown_code(page: str) -> str:
    """The text area's value as a browser reads it: one leading newline is dropped."""
    raw = re.search(r'<textarea id="f-code"[^>]*>(.*?)</textarea>', page, re.S).group(1)
    return html.unescape(raw).removeprefix("\n")


class _Csp(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.found: list[str] = []

    def handle_starttag(self, tag, attrs) -> None:
        names = {key.lower() for key, _ in attrs}
        if tag == "style" or (tag == "script" and "src" not in names):
            self.found.append(tag)
        self.found += [n for n in names if n == "style" or n.startswith(("on", "hx-on"))]


def assert_csp_clean(page: str) -> None:
    parser = _Csp()
    parser.feed(page)
    assert parser.found == []


def approved(controller, h, kind: str, name: str, **fields) -> str:
    admin = h.api_client(controller, "admin")
    payload = f"{kind}:{name}".encode()
    sha = hashlib.sha256(payload).hexdigest()
    uid = admin.post("/blobs/uploads", json={"sha256": sha, "size": len(payload)}).json()[
        "upload_id"
    ]
    headers = {CHUNK_SHA256_HEADER: sha, CHUNK_RAW_SIZE_HEADER: str(len(payload))}
    admin.put(f"/blobs/uploads/{uid}", params={"offset": 0}, content=payload, headers=headers)
    assert admin.post(f"/blobs/uploads/{uid}/complete").status_code == 200
    files = [{"path": "f", "sha256": sha, "size": len(payload)}]
    body = {"schema_version": 1, "kind": kind, "name": name, "version": "1", "files": files}
    made = admin.post("/packages", json={**body, **fields})
    assert made.status_code == 201, made.text
    digest = made.json()["digest"]
    assert admin.post(f"/admin/packages/{digest}/approve").status_code == 200
    return digest


@pytest.fixture
def torch_env(controller, h) -> str:
    lock = [{"name": "torch", "version": "2.14.1"}]
    return approved(
        controller, h, "environment", "torch-py313", python="3.13", platform="win_amd64", lock=lock
    )


# -- the page ------------------------------------------------------------------------------


def test_the_starter_is_valid_python_and_uses_no_network():
    compile(STARTER, "main.py", "exec")
    assert "cuda" in STARTER and 'Path("out")' in STARTER
    assert not re.search(r"http|urllib|requests|download|inputs/", STARTER)


def test_the_page_offers_the_starter_gpu_and_the_torch_environment(ada, torch_env):
    page = ada.get("/projects/write")
    assert page.status_code == 200
    assert shown_code(page.text) == STARTER
    assert re.search(r'value="gpu" checked', page.text)
    assert f'<option value="{torch_env}" selected>' in page.text
    assert OFF in page.text  # the production default
    assert_csp_clean(page.text)
    assert 'href="/projects/write"' in ada.get("/projects").text


def test_the_page_needs_a_session(browser):
    assert browser.get("/projects/write").headers["location"].startswith("/signin")


def test_creating_writes_the_two_files_and_checks_them(
    ada, torch_env, controller, h, portal_settings
):
    data = approved(controller, h, "dataset", "cats")
    url = created(ada, environment=torch_env, dataset=data, code="a = 1\r\nb = 2\rc = 3")
    root = folder(portal_settings, url)
    assert sorted(p.name for p in root.iterdir()) == ["main.py", "udcs.toml"]
    assert (root / "main.py").read_bytes() == b"a = 1\nb = 2\nc = 3\n"
    spec = tomllib.loads((root / "udcs.toml").read_text(encoding="utf-8"))
    assert spec["project"]["resource_class"] == "gpu"
    assert spec["project"]["python"] == "3.13"  # the environment's own
    assert spec["environment"]["digest"] == torch_env
    assert spec["datasets"] == [{"name": "cats", "digest": data}]
    page = ada.get(url).text
    assert "passes every check" in page and 'value="4096"' in page
    assert_csp_clean(page)


def test_the_starter_passes_the_checks(ada, torch_env):
    url = created(ada, environment=torch_env, code=STARTER.replace("\n", "\r\n"))
    page = ada.get(url).text
    assert "passes every check" in page and shown_code(page) == STARTER


@pytest.mark.parametrize("code", [HOSTILE, "\n\n# starts with blank lines\n", "x = 'é漢😀'\n"])
def test_code_round_trips_escaped(ada, code):
    page = ada.get(created(ada, code=code)).text
    assert shown_code(page) == code
    assert "<script>alert" not in page
    assert_csp_clean(page)


@pytest.mark.parametrize(
    ("fields", "marked"),
    [
        ({"name": "../../evil"}, "f-name"),
        ({"name": ""}, "f-name"),
        ({"name": '"><script>x</script>'}, "f-name"),
        ({"code": " \r\n "}, "f-code"),
        ({"code": "a\x00b"}, "f-code"),
        ({"environment": "../../admin/users"}, "f-environment"),
        ({"environment": "a" * 64}, "f-environment"),
        ({"dataset": "b" * 64}, "f-dataset"),
        ({"memory_mb": "999999"}, "f-memory_mb"),
        ({"memory_mb": "lots"}, "f-memory_mb"),
    ],
)
def test_a_refused_form_keeps_the_code_and_creates_nothing(ada, portal_settings, fields, marked):
    response = write(ada, **{"code": "keep = 'me'\n", **fields})
    assert response.status_code == 400
    assert re.search(rf'id="{marked}"[^>]*aria-invalid="true"', response.text)
    assert "<script>x" not in response.text
    if "code" not in fields:
        assert "keep = 'me'" in shown_code(response.text)
    assert workspaces(portal_settings) == []
    assert_csp_clean(response.text)


def test_a_resource_class_outside_the_two_is_refused(ada, portal_settings):
    for value in ("disk", "nonsense"):
        response = write(ada, resource_class=value)
        assert response.status_code == 400 and "Choose GPU or CPU." in response.text
    assert workspaces(portal_settings) == []


def test_a_dataset_mount_name_cannot_be_a_path(ada, controller, h, portal_settings):
    data = approved(controller, h, "dataset", "cats")
    assert write(ada, dataset=data, dataset_name="../x").status_code == 400
    assert workspaces(portal_settings) == []


def test_extra_fields_cannot_name_a_file(ada, portal_settings):
    url = created(ada, filename="../evil.py", script="evil.py", files="evil.py")
    assert sorted(p.name for p in folder(portal_settings, url).iterdir()) == [
        "main.py",
        "udcs.toml",
    ]


def test_the_size_limits(ada, portal_settings):
    # Every byte escaped as three: the largest accepted code still fits the body limit.
    assert write(ada, code="é" * (routes.CODE_MAX_BYTES // 2 - 1)).status_code == 303
    before = workspaces(portal_settings)
    over = write(ada, code="x" * (routes.CODE_MAX_BYTES + 1))
    assert over.status_code == 400 and "at most" in over.text
    assert write(ada, code="x" * (routes.CODE_BODY_LIMIT + 1)).status_code == 413
    assert workspaces(portal_settings) == before


def test_the_user_quota_and_the_policy_apply(ada, portal_app, controller, portal_settings, h):
    created(ada, code="x = 1\n" * 100)
    other = h.Browser(TestClient(portal_app, base_url=h.PUBLIC, follow_redirects=False))
    other.signin()
    portal_app.state.settings = portal_app.state.settings.model_copy(
        update={"workspace_bytes_per_user": 700}
    )
    refused = write(other, code="y = 1\n" * 100)
    assert refused.status_code == 413 and "too many uploaded files" in refused.text
    controller.state.settings = controller.state.settings.model_copy(
        update={"package_policy_json": '{"max_file_bytes": 10}'}
    )
    assert write(ada, code="z = 1\n" * 5).status_code == 413
    assert len(workspaces(portal_settings)) == 1


# -- CSRF and ownership ----------------------------------------------------------------------


@pytest.mark.parametrize("bad", [{}, {"csrf": "wrong"}])
def test_every_code_post_needs_the_token(ada, user_code, controller, h, portal_settings, bad):
    assert ada.post("/projects/write", data={**bad, "name": "x", "code": CODE}).status_code == 403
    assert workspaces(portal_settings) == []
    url = created(ada)
    response = ada.post(f"{url}/code", data={**bad, "code": "evil\n", "then": "submit"})
    assert response.status_code == 403
    assert (folder(portal_settings, url) / "main.py").read_text() == CODE
    assert jobs_of(h, controller) == []
    assert ada.post("/jobs/" + "0" * 32 + "/edit", data=bad).status_code == 403


def test_a_foreign_origin_and_multipart_are_refused(ada, portal_settings):
    data = {"csrf": token(ada), "name": "x", "code": CODE}
    evil = ada.post("/projects/write", data=data, headers={"Origin": "https://evil.test"})
    assert evil.status_code == 403
    parts = {key: (None, value) for key, value in data.items()}
    assert ada.post("/projects/write", files=parts).status_code == 403
    assert workspaces(portal_settings) == []
    url = created(ada)
    evil = ada.post(f"{url}/code", data=data, headers={"Origin": "https://evil.test"})
    assert evil.status_code == 403


def test_another_session_gets_404(ada, portal_app, h, portal_settings):
    url = created(ada)
    for who in ("sam", "ada"):
        other = h.Browser(TestClient(portal_app, base_url=h.PUBLIC, follow_redirects=False))
        other.signin(who)
        assert other.get(url).status_code == 404
        assert save(other, url, "evil\n").status_code == 404
    assert save(ada, "/projects/w/..%2f..%2fx", "evil\n").status_code == 404
    assert (folder(portal_settings, url) / "main.py").read_text() == CODE


# -- editing ---------------------------------------------------------------------------------


def test_saving_replaces_the_code_and_leaves_nothing_behind(ada, portal_settings):
    url = created(ada)
    root = folder(portal_settings, url)
    os.utime(root, (1, 1))
    response = save(ada, url, "new = 1\r\n")
    assert response.status_code == 303 and response.headers["location"] == url
    assert (root / "main.py").read_bytes() == b"new = 1\n"
    assert root.stat().st_mtime > 1  # the hour starts again
    assert workspaces(portal_settings) == [root.name]
    assert shown_code(ada.get(url).text) == "new = 1\n"


def test_a_refused_save_keeps_both_versions(ada, portal_settings):
    url = created(ada)
    response = save(ada, url, "bad\x00code")
    assert response.status_code == 400
    assert re.search(r'id="f-code"[^>]*aria-invalid="true"', response.text)
    assert "bad" in shown_code(response.text)
    assert (folder(portal_settings, url) / "main.py").read_text() == CODE


def test_a_save_after_the_project_expired_does_not_lose_the_code(ada, portal_settings):
    url = created(ada)
    routes.sweep_workspaces(Path(portal_settings.tmp_dir), datetime.now(UTC) + timedelta(hours=2))
    response = save(ada, url, "precious = 1\n")
    assert response.status_code == 410
    assert "precious = 1" in shown_code(response.text)
    assert 'action="/projects/write"' in response.text


def test_a_secret_in_the_code_is_flagged_and_can_be_fixed(ada, user_code, controller, h):
    url = created(ada, code="k = '-----BEGIN RSA PRIVATE KEY-----'\n")
    assert "looks like it contains a private key" in ada.get(url).text
    refused = save(ada, url, "k = '-----BEGIN RSA PRIVATE KEY-----' \n", then="submit")
    assert refused.status_code == 400 and jobs_of(h, controller) == []
    save(ada, url, CODE)
    assert "passes every check" in ada.get(url).text


def test_choosing_an_environment_later_takes_its_python(ada, torch_env, portal_settings):
    url = created(ada)
    data = {"csrf": token(ada), "environment": torch_env, "requirements": "torch==2.14.1"}
    assert ada.post(f"{url}/dependencies", data=data).status_code == 303
    assert 'python = "3.13"' in (folder(portal_settings, url) / "udcs.toml").read_text()
    assert "passes every check" in ada.get(url).text


# -- submit, and back ------------------------------------------------------------------------


def test_with_user_code_off_no_job_is_created(ada, controller, h):
    url = created(ada)
    page = ada.get(url).text
    assert re.search(r'name="then" value="submit" disabled', page)
    response = save(ada, url, "changed = 1\n", then="submit")
    assert response.status_code == 200 and "No job was created" in response.text
    assert jobs_of(h, controller) == []


@pytest.mark.parametrize(
    ("fields", "kind", "memory"),
    [
        ({}, "gpu", 4096),
        ({"resource_class": "cpu"}, "cpu", 256),
        ({"memory_mb": "2,048"}, "gpu", 2048),
    ],
)
def test_save_and_submit_creates_the_job(ada, user_code, controller, h, fields, kind, memory):
    url = created(ada, **fields)
    response = save(ada, url, "second = 1\n", then="submit")
    assert response.status_code == 303, response.text[:2000]
    [job] = jobs_of(h, controller)
    assert response.headers["location"] == f"/jobs/{job['id']}"
    assert (job["kind"], job["memory_mb"]) == (kind, memory)
    manifest = h.api_client(controller, "ada").get(f"/packages/{job['package']}").json()["manifest"]
    assert [f["path"] for f in manifest["files"]] == ["main.py"]
    assert manifest["files"][0]["sha256"] == hashlib.sha256(b"second = 1\n").hexdigest()


def test_the_job_page_leads_back_to_the_code_even_when_the_project_is_gone(
    ada, user_code, torch_env, portal_app, portal_settings, h
):
    url = created(ada, environment=torch_env, code=HOSTILE, memory_mb="1024")
    job = save(ada, url, HOSTILE, then="submit").headers["location"]
    page = ada.get(job).text
    assert f'href="{url}"' in page and f'action="{job}/edit"' in page
    assert_csp_clean(page)
    before = tomllib.loads((folder(portal_settings, url) / "udcs.toml").read_text())
    ada.post(f"{url}/discard", data={"csrf": token(ada)})
    page = ada.get(job).text
    assert "Back to the project" not in page and f'action="{job}/edit"' in page

    other = h.Browser(TestClient(portal_app, base_url=h.PUBLIC, follow_redirects=False))
    other.signin("sam")
    assert other.post(f"{job}/edit", data={"csrf": token(other)}).status_code == 404

    again = ada.post(f"{job}/edit", data={"csrf": token(ada)})
    assert again.status_code == 303, again.text[:2000]
    reopened = again.headers["location"]
    assert reopened != url
    root = folder(portal_settings, reopened)
    assert workspaces(portal_settings) == [root.name]  # no scratch left
    assert tomllib.loads((root / "udcs.toml").read_text()) == before
    text = ada.get(reopened).text
    assert shown_code(text) == HOSTILE and 'value="1024"' in text


def test_a_catalog_job_has_no_code_to_edit(ada, controller, h):
    job = h.submit_job(controller, "ada")["id"]
    assert "/edit" not in ada.get(f"/jobs/{job}").text
    assert ada.post(f"/jobs/{job}/edit", data={"csrf": token(ada)}).status_code == 409
    assert ada.post("/jobs/..%2fx/edit", data={"csrf": token(ada)}).status_code == 404


def test_a_folder_project_has_no_editor(ada, portal_settings):
    url = created(ada)
    (folder(portal_settings, url) / "helper.py").write_text("x = 1\n")
    assert 'id="f-code"' not in ada.get(url).text
    assert save(ada, url, "evil\n").status_code == 404
    assert (folder(portal_settings, url) / "main.py").read_text() == CODE
