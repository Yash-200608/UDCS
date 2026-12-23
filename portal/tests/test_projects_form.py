"""Projects: the list, the new-project form, the udcs.toml preview and download."""

from __future__ import annotations

import hashlib

import pytest
from fastapi.testclient import TestClient

import udcs_portal.app as portal_app_module
from udcs_client.spec import ProjectSpec, load_spec, render_spec
from udcs_portal.routes import projects
from udcs_shared.packages import CHUNK_RAW_SIZE_HEADER, CHUNK_SHA256_HEADER

LOCK = [{"name": "numpy", "version": "2.1.3"}, {"name": "scipy", "version": "1.14.1"}]


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def upload(http, data: bytes) -> None:
    start = http.post("/blobs/uploads", json={"sha256": sha(data), "size": len(data)})
    assert start.status_code == 200, start.text
    uid = start.json()["upload_id"]
    if uid is None:
        return
    put = http.put(
        f"/blobs/uploads/{uid}",
        params={"offset": 0},
        content=data,
        headers={CHUNK_SHA256_HEADER: sha(data), CHUNK_RAW_SIZE_HEADER: str(len(data))},
    )
    assert put.status_code == 200, put.text
    assert http.post(f"/blobs/uploads/{uid}/complete").status_code == 200


@pytest.fixture(autouse=True)
def with_projects_router(monkeypatch):
    """The orchestrator registers the router in app.py; until then add it here."""
    original = portal_app_module.create_web_app

    def create(settings, *, routers, **kwargs):
        if projects.router not in routers:
            routers = [*routers, projects.router]
        return original(settings, routers=routers, **kwargs)

    monkeypatch.setattr(portal_app_module, "create_web_app", create)


@pytest.fixture
def register(controller, h):
    admin_http = h.api_client(controller, "admin")

    def _make(kind, name, version="1", *, approve=True, owner="admin", **fields) -> str:
        admin = h.api_client(controller, owner) if owner != "admin" else admin_http
        payload = f"{kind}:{name}:{version}".encode()
        upload(admin, payload)
        if kind == "environment":
            fields.setdefault("platform", "win_amd64")
            fields.setdefault("lock", LOCK)
        if kind == "package":
            fields.setdefault("entry", {"script": "main.py"})
        entry = {"sha256": sha(payload), "size": len(payload)}
        body = {
            "schema_version": 1,
            "kind": kind,
            "name": name,
            "version": version,
            "files": [{"path": "main.py" if kind == "package" else "f0.txt", **entry}],
            **fields,
        }
        made = admin.post("/packages", json=body)
        assert made.status_code == 201, made.text
        digest = made.json()["digest"]
        if approve:
            assert admin_http.post(f"/admin/packages/{digest}/approve").status_code == 200
        return digest

    return _make


@pytest.fixture
def env(register) -> str:
    return register("environment", "base-env", "1")


@pytest.fixture
def signed(browser):
    assert browser.signin().status_code == 303
    return browser


def fields(csrf: str, **over) -> dict:
    data = {
        "csrf": csrf,
        "name": "demo",
        "version": "0.1.0",
        "python": "3.12",
        "script": "main.py",
        "args": "--fast\n10",
        "resource_class": "cpu",
        "environment": "",
        "requirements": "",
        "include": "**/*.py",
        "allow_flagged": "",
    }
    data.update(over)
    return data


def token(browser) -> str:
    return browser.csrf_from(browser.get("/projects/new"))


def preview(browser, **over):
    return browser.post("/projects/new/preview", data=fields(token(browser), **over))


def toml_of(html: str) -> str:
    import html as htmllib

    start = html.index('<pre class="toml" id="toml-preview">') + len(
        '<pre class="toml" id="toml-preview">'
    )
    return htmllib.unescape(html[start : html.index("</pre>", start)])


# -- form -------------------------------------------------------------------------------------


def test_form_page_lists_approved_environments_and_datasets(signed, register, env):
    ds = register("dataset", "iris", "1")
    register("environment", "unapproved-env", "1", approve=False)
    html = signed.get("/projects/new").text
    assert env in html and ds in html and "unapproved-env" not in html


def test_bad_name_is_a_field_error(signed):
    response = preview(signed, name="bad name!")
    assert response.status_code == 422
    assert 'id="f-name-error"' in response.text
    assert "use letters, digits" in response.text
    assert "toml-preview" not in response.text


def test_range_pin_is_refused_with_the_cli_message(signed, env):
    response = preview(signed, environment=env, requirements="numpy>=1")
    assert response.status_code == 422
    assert "dependencies must be exact pins like" in response.text
    assert 'id="e-requirements"' in response.text


def test_unknown_environment_digest_is_refused(signed):
    response = preview(signed, environment="a" * 64)
    assert response.status_code == 422
    assert "is not an approved environment on this deployment" in response.text
    assert 'id="e-environment"' in response.text


def test_unapproved_environment_is_refused(signed, register):
    pending = register("environment", "pending", "1", approve=False)
    response = preview(signed, environment=pending)
    assert response.status_code == 422
    assert "is not an approved environment" in response.text


def test_requirements_without_environment_are_refused(signed):
    response = preview(signed, requirements="numpy==2.1.3")
    assert response.status_code == 422
    assert "need environment.digest" in response.text


def test_entry_script_and_datasets_errors_are_per_field(signed, register):
    ds = register("dataset", "iris", "1")
    response = signed.post(
        "/projects/new/preview",
        data={**fields(token(signed), script="main.txt"), "dataset_0": ds, "dataset_name_0": ""},
    )
    assert response.status_code == 422
    assert 'id="f-script-error"' in response.text
    assert 'id="e-dataset_name_0"' in response.text


def test_unapproved_dataset_is_refused(signed):
    response = signed.post(
        "/projects/new/preview",
        data={**fields(token(signed)), "dataset_0": "b" * 64, "dataset_name_0": "iris"},
    )
    assert response.status_code == 422
    assert "is not an approved dataset on this deployment" in response.text


# -- preview and download ---------------------------------------------------------------------


def test_preview_equals_render_spec(signed, env, register):
    ds = register("dataset", "iris", "1")
    response = signed.post(
        "/projects/new/preview",
        data={
            **fields(
                token(signed),
                environment=env,
                requirements="numpy==2.1.3\nscipy==1.14.1",
                resource_class="memory",
            ),
            "dataset_0": ds,
            "dataset_name_0": "iris",
        },
    )
    assert response.status_code == 200, response.text
    shown = toml_of(response.text)
    expected = ProjectSpec.model_validate(
        {
            "project": {"name": "demo", "version": "0.1.0", "resource_class": "memory"},
            "entry": {"script": "main.py", "args": ["--fast", "10"]},
            "environment": {
                "digest": env,
                "requirements": ["numpy==2.1.3", "scipy==1.14.1"],
            },
            "datasets": [{"name": "iris", "digest": ds}],
            "files": {"include": ["**/*.py"]},
        }
    )
    assert shown == render_spec(expected)
    assert "in the environment" in response.text
    assert "not in the environment" not in response.text


def test_download_reloads_through_load_spec(signed, env, tmp_path):
    data = fields(token(signed), environment=env, requirements="numpy==2.1.3")
    response = signed.post("/projects/new/udcs.toml", data=data)
    assert response.status_code == 200
    assert response.headers["content-disposition"] == 'attachment; filename="udcs.toml"'
    assert response.headers["content-type"] == "text/plain; charset=utf-8"
    assert response.headers["x-content-type-options"] == "nosniff"
    path = tmp_path / "udcs.toml"
    path.write_bytes(response.content)
    loaded = load_spec(path)
    assert loaded.project.name == "demo"
    assert loaded.entry.args == ["--fast", "10"]
    assert loaded.environment.requirements == ["numpy==2.1.3"]
    assert response.text == render_spec(loaded)
    shown = toml_of(preview(signed, environment=env, requirements="numpy==2.1.3").text)
    assert shown == response.text


def test_download_refuses_an_invalid_form(signed):
    response = signed.post("/projects/new/udcs.toml", data=fields(token(signed), name=""))
    assert response.status_code == 422
    assert "attachment" not in response.headers.get("content-disposition", "")


def test_lock_diff_marks_missing_pins(signed, env):
    response = preview(signed, environment=env, requirements="numpy==2.1.3\npandas==2.2.0")
    assert response.status_code == 422
    html = response.text
    assert "deps__item--ok" in html and "deps__item--missing" in html
    assert "pandas==2.2.0 is not in the approved environment" in html
    assert "not in the environment" in html
    assert "scipy==1.14.1" in html  # the lock is listed
    assert "toml-preview" not in html


def test_wrong_version_of_a_locked_package_says_what_it_provides(signed, env):
    response = preview(signed, environment=env, requirements="numpy==9.9.9")
    assert "it provides numpy==2.1.3" in response.text


def test_python_mismatch_is_refused(signed, env):
    response = preview(signed, environment=env, python="3.11")
    assert response.status_code == 422
    assert "package needs Python 3.11" in response.text


# -- CSRF -------------------------------------------------------------------------------------


@pytest.mark.parametrize("path", ["/projects/new/preview", "/projects/new/udcs.toml"])
def test_posts_require_csrf(signed, path):
    assert signed.post(path, data=fields("wrong")).status_code == 403
    no_token = fields("")
    del no_token["csrf"]
    assert signed.post(path, data=no_token).status_code == 403


# -- list -------------------------------------------------------------------------------------


def test_empty_state_for_a_user_without_package_jobs(signed, controller, h):
    h.submit_job(controller, "ada", "demo job")  # a catalog job is not a project
    html = __import__("html").unescape(signed.get("/projects").text)
    assert "UDCS doesn't keep a project list. A project is a folder with udcs.toml." in html
    assert 'href="/projects/new"' in html and 'href="/projects/open"' in html


def test_projects_list_shows_only_the_owners_registered_package_runs(
    controller, h, register, portal_app
):
    from sqlalchemy import text

    mine = register("package", "mine-project", "2.0", approve=False, owner="ada")
    theirs = register("package", "theirs-project", "1.0", approve=False, owner="sam")
    with controller.state.sessionmaker() as db:
        owners = {}
        for username in ("ada", "sam"):
            owners[username] = h.submit_job(controller, username, f"{username}-job")["id"]
        for username, digest in (("ada", mine), ("sam", theirs)):
            db.execute(
                text("UPDATE jobs SET package_digest = :d WHERE id = :i"),
                {"d": digest, "i": owners[username].replace("-", "")},
            )
        db.commit()
    with TestClient(portal_app, base_url=h.PUBLIC, follow_redirects=False) as client:
        browser = h.Browser(client)
        assert browser.signin("ada").status_code == 303
        html = browser.get("/projects").text
    assert "mine-project" in html and "2.0" in html
    assert "theirs-project" not in html
    assert "doesn't keep a project list. A project is a folder" not in html


def test_the_form_is_parsed_with_the_app_wide_limits(signed, monkeypatch):
    from starlette.requests import Request

    from udcs_web_common.csrf import FORM_LIMITS

    seen: list[dict] = []
    original = Request.form

    def spy(self, **kwargs):
        seen.append(kwargs)
        return original(self, **kwargs)

    monkeypatch.setattr(Request, "form", spy)
    assert preview(signed).status_code == 200
    assert seen and all(kwargs == FORM_LIMITS for kwargs in seen)
