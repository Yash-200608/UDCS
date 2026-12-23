"""Try the pool, Data and environments, and Account, through the real in-process controller."""

from __future__ import annotations

import hashlib
import re

import pytest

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


@pytest.fixture
def register(controller, h):
    admin = h.api_client(controller, "admin")

    def _make(kind, name, version="1", *, approve=True, files=1, **fields) -> str:
        payload = f"{kind}:{name}:{version}".encode()
        upload(admin, payload)
        if kind == "environment":
            fields.setdefault("platform", "win_amd64")
            fields.setdefault("lock", LOCK)
        entry = {"sha256": sha(payload), "size": len(payload)}
        body = {
            "schema_version": 1,
            "kind": kind,
            "name": name,
            "version": version,
            "files": [{"path": f"f{i}.txt", **entry} for i in range(files)],
            **fields,
        }
        made = admin.post("/packages", json=body)
        assert made.status_code == 201, made.text
        digest = made.json()["digest"]
        if approve:
            assert admin.post(f"/admin/packages/{digest}/approve").status_code == 200
        return digest

    return _make


def form(browser, **values):
    page = browser.get("/pool/try")
    assert page.status_code == 200, page.text
    data = {
        "csrf": browser.csrf_from(page),
        "kind": "cpu",
        "units": "200000",
        "memory_mb": "256",
        "name": "",
    }
    data.update(values)
    return browser.post("/pool/try", data=data)


# -- Try the pool -------------------------------------------------------------------------


def test_try_requires_sign_in(browser):
    assert browser.get("/pool/try").status_code == 303


def test_try_renders_the_form_and_the_h9_note(browser):
    browser.signin("sam")
    html = browser.get("/pool/try").text
    assert "built-in test computation" in html
    assert 'aria-current="page"' in html and 'href="/pool/try"' in html
    for kind in ("cpu", "memory", "disk", "gpu"):
        assert f'name="kind" id="kind-{kind}" value="{kind}"' in html
    assert "Processor work" in html and "Uses a graphics card, when one is available." in html
    assert 'value="1200"' in html and 'value="256"' in html
    assert "Running your own code is switched off on this deployment." in html
    assert "priority" not in html.lower()
    assert "style=" not in html and "<script>" not in html


def test_h9_note_absent_when_user_code_is_enabled(browser, controller):
    controller.state.settings = controller.state.settings.model_copy(
        update={"user_code_enabled": True}
    )
    browser.signin("sam")
    assert "switched off" not in browser.get("/pool/try").text


def test_valid_submit_redirects_to_the_job(browser, controller, h):
    browser.signin("sam")
    response = form(browser, kind="memory", units="5000", memory_mb="64", name="my demo")
    assert response.status_code == 303
    job_id = response.headers["location"].removeprefix("/jobs/")
    job = h.api_client(controller, "sam").get(f"/jobs/{job_id}").json()
    assert (job["name"], job["kind"], job["total_units"], job["memory_mb"]) == (
        "my demo",
        "memory",
        5000,
        64,
    )


def test_priority_is_ignored(browser, controller, h):
    browser.signin("ada")
    response = form(browser, priority="90")
    assert response.status_code == 303
    job_id = response.headers["location"].removeprefix("/jobs/")
    assert h.api_client(controller, "ada").get(f"/jobs/{job_id}").json()["priority"] == 0


@pytest.mark.parametrize(
    ("values", "message"),
    [
        ({"units": "0"}, "Units must be a whole number from 1 to 10,000,000."),
        ({"units": "10000001"}, "Units must be a whole number"),
        ({"units": "abc"}, "Units must be a whole number"),
        ({"units": "-5"}, "Units must be a whole number"),
        ({"memory_mb": "15"}, "Memory must be a whole number from 16 to 4,096 MB."),
        ({"memory_mb": "4097"}, "Memory must be a whole number"),
        ({"kind": "quantum"}, "Choose one of the four kinds"),
        ({"kind": ""}, "Choose one of the four kinds"),
        ({"name": "x" * 129}, "at most 128 characters"),
    ],
)
def test_server_side_validation_rejects_bad_input(browser, controller, h, values, message):
    browser.signin("sam")
    response = form(browser, **values)
    assert response.status_code == 422
    assert message in response.text
    assert 'aria-invalid="true"' in response.text or "kinds--error" in response.text
    assert h.api_client(controller, "sam").get("/jobs").json() == []


def test_boundaries_are_accepted(browser):
    browser.signin("sam")
    assert form(browser, units="1", memory_mb="16", name="x" * 128).status_code == 303
    assert form(browser, units="10000000", memory_mb="4096").status_code == 303


def test_too_many_unfinished_jobs_is_inline(browser, controller, h):
    controller.state.settings = controller.state.settings.model_copy(
        update={"max_active_jobs_per_user": 1}
    )
    browser.signin("sam")
    assert form(browser).status_code == 303
    response = form(browser, name="second")
    assert response.status_code == 429
    assert "You have too many unfinished jobs. Wait for some to finish or cancel one." in (
        response.text
    )
    assert 'value="second"' in response.text  # the form keeps what was typed
    assert len(h.api_client(controller, "sam").get("/jobs").json()) == 1


def test_post_requires_csrf(browser, controller, h):
    browser.signin("sam")
    response = browser.post(
        "/pool/try", data={"kind": "cpu", "units": "10", "memory_mb": "64", "csrf": "wrong"}
    )
    assert response.status_code == 403
    assert h.api_client(controller, "sam").get("/jobs").json() == []


# -- Data and environments ----------------------------------------------------------------


def test_data_lists_approved_only(browser, register):
    approved = register(
        "environment", "sci-py312", "2026.11", python="3.12", platform="win_amd64", lock=LOCK
    )
    register("environment", "pending-env", approve=False, lock=LOCK)
    dataset = register("dataset", "cats", "2")
    register("dataset", "hidden-data", approve=False)
    browser.signin("sam")
    html = browser.get("/data").text
    assert "sci-py312" in html and "2026.11" in html and "3.12" in html and "win_amd64" in html
    assert f'href="/data/{approved}"' in html and f'href="/data/{dataset}"' in html
    assert "cats" in html
    assert "pending-env" not in html and "hidden-data" not in html
    assert 'aria-current="page"' in html


def test_data_empty_states(browser):
    browser.signin("sam")
    html = browser.get("/data").text
    assert "No approved environments yet." in html
    assert "UDCS IT publishes these." in html
    assert "No approved datasets yet." in html


def test_environment_detail_shows_the_lock(browser, register):
    digest = register("environment", "sci-py312", "2026.11", python="3.12", lock=LOCK)
    browser.signin("sam")
    html = browser.get(f"/data/{digest}").text
    assert "numpy==2.1.3" in html and "scipy==1.14.1" in html
    assert "Environment" in html and "sci-py312" in html


def test_environment_detail_caps_a_long_lock(browser, register):
    lock = [{"name": f"pkg{i}", "version": "1.0"} for i in range(230)]
    digest = register("environment", "big", lock=lock)
    browser.signin("sam")
    html = browser.get(f"/data/{digest}").text
    assert "pkg199==1.0" in html and "pkg200==1.0" not in html
    assert "and 30 more" in html


def test_dataset_detail_shows_counts_not_paths(browser, register):
    digest = register("dataset", "cats", files=3)
    browser.signin("sam")
    html = browser.get(f"/data/{digest}").text
    assert "Dataset" in html and "<dd>3</dd>" in html
    assert "f0.txt" not in html and "What it contains" not in html
    # A dataset has no Python version (the manifest field is only a default there).
    assert "<dt>Python</dt><dd>—</dd>" in html


def test_unknown_unapproved_and_malformed_digests_are_404(browser, register):
    pending = register("environment", "pending-env", approve=False)
    browser.signin("sam")
    for digest in ("0" * 64, pending, "not-hex", "A" * 64, "../../etc"):
        assert browser.get(f"/data/{digest}").status_code == 404


# -- Account ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("username", "role"), [("sam", "Student"), ("ada", "Researcher"), ("admin", "Administrator")]
)
def test_account_shows_role_and_expiry(browser, username, role):
    browser.signin(username)
    html = browser.get("/account").text
    assert username.title() in html and role in html
    assert "This session ends" in html and "UTC" in html and "<time" in html
    assert "30 minutes" in html
    assert "To change your password, ask UDCS IT." in html
    assert 'action="/signout"' in html
    assert 'type="password"' not in html and "new password" not in html.lower()


def test_account_requires_sign_in(browser):
    assert browser.get("/account").status_code == 303


# -- no machine identity ------------------------------------------------------------------


def test_no_node_identity_in_any_page(browser, controller, clock, h, register):
    node = h.SimulatedNode(controller, clock, "SECRET-HOST-77")
    digest = register("environment", "sci", lock=LOCK)
    browser.signin("sam")
    form(browser)
    node.claim()
    pages = ["/pool/try", "/data", f"/data/{digest}", "/account"]
    bodies = [browser.get(p).text for p in pages]
    for body in bodies:
        assert "SECRET-HOST-77" not in body and "SIM-LAB" not in body
        assert not re.search(r"node[_ -]?id", body, re.I)
