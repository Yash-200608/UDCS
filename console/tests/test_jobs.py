"""/jobs: the job and job-group tables, cancel actions and keyset paging (W4)."""

from __future__ import annotations

import re

import pytest
from fastapi.testclient import TestClient

from udcs_client.output import ClientError
from udcs_console import admin_api
from udcs_console.routes import work

API = "/api/v1"
PASSWORD = "correct-horse-battery"


@pytest.fixture
def direct(controller):
    """The controller, called as a researcher would (not through the console)."""
    with TestClient(controller, base_url="https://controller.test") as client:
        token = client.post(
            f"{API}/auth/login", json={"username": "ada", "password": PASSWORD}
        ).json()["access_token"]
        client.headers["Authorization"] = f"Bearer {token}"
        yield client


def _submit(direct, name="", units=10):
    response = direct.post(f"{API}/jobs", json={"kind": "cpu", "total_units": units, "name": name})
    assert response.status_code == 201, response.text
    return response.json()


def _job(direct, job_id):
    return direct.get(f"{API}/jobs/{job_id}").json()


def test_jobs_page_renders_empty_and_populated(browser, direct):
    browser.signin("root")
    empty = browser.get("/jobs")
    assert empty.status_code == 200 and "No jobs match" in empty.text
    _submit(direct, name="<b>x</b>")
    page = browser.get("/jobs")
    assert page.status_code == 200
    assert "&lt;b&gt;x&lt;/b&gt;" in page.text and "<b>x</b>" not in page.text
    assert "ada" in page.text and "queued" in page.text
    assert browser.get("/jobs?view=groups").status_code == 200
    assert "No job groups match" in browser.get("/jobs?view=groups").text


def test_cancel_a_queued_job(browser, direct):
    job = _submit(direct, name="to-cancel")
    browser.signin("root")
    page = browser.get("/jobs")
    assert f'action="/jobs/{job["id"]}/cancel"' in page.text
    response = browser.post(f"/jobs/{job['id']}/cancel", data={"csrf": browser.csrf_from(page)})
    assert response.status_code == 303
    assert _job(direct, job["id"])["state"] == "cancelled"
    after = browser.get("/jobs")
    assert f'action="/jobs/{job["id"]}/cancel"' not in after.text
    assert browser.get("/jobs?state=queued").text.count("to-cancel") == 0


def test_cancel_without_csrf_is_refused(browser, direct):
    job = _submit(direct)
    browser.signin("root")
    response = browser.post(f"/jobs/{job['id']}/cancel", data={})
    assert response.status_code in (400, 403)
    assert _job(direct, job["id"])["state"] == "queued"


def test_cancel_group(browser, direct):
    body = {
        "name": "arr",
        "mode": "array",
        "tasks": 3,
        "template": {"kind": "cpu", "total_units": 5},
    }
    group = direct.post(f"{API}/job-groups", json=body)
    assert group.status_code == 201, group.text
    group_id = group.json()["id"]
    browser.signin("root")
    page = browser.get("/jobs?view=groups")
    assert "arr" in page.text and "array" in page.text
    assert f'action="/job-groups/{group_id}/cancel"' in page.text
    tasks = browser.get("/jobs")
    assert group_id in tasks.text  # grouped tasks show their group
    response = browser.post(
        f"/job-groups/{group_id}/cancel", data={"csrf": browser.csrf_from(page)}
    )
    assert response.status_code == 303
    assert direct.get(f"{API}/job-groups/{group_id}").json()["state"] == "cancelled"


def test_paging_with_equal_timestamps_has_no_gaps_or_duplicates(browser, direct, monkeypatch):
    monkeypatch.setattr(work, "PAGE", 2)
    names = [f"job-{i}" for i in range(5)]
    for name in names:
        _submit(direct, name=name)  # the frozen clock gives every job one created_at
    browser.signin("root")
    seen: list[str] = []
    url = "/jobs"
    pages = 0
    while url:
        page = browser.get(url)
        assert page.status_code == 200
        seen += re.findall(r"<td>(job-\d)</td>", page.text)
        pages += 1
        link = re.search(r'href="(/jobs\?[^"]*before=[^"]+)"', page.text)
        url = link.group(1).replace("&amp;", "&") if link else ""
        assert pages < 10
    assert pages == 3
    assert sorted(seen) == names and len(seen) == len(set(seen))


def test_ids_are_checked_before_any_controller_call(browser, monkeypatch):
    browser.signin("root")
    page = browser.get("/jobs")
    token = browser.csrf_from(page)

    def boom(*args, **kwargs):
        raise AssertionError("the controller must not be called")

    monkeypatch.setattr(admin_api, "post", boom)
    for path in (
        "/jobs/abc%3Fx=1/cancel",
        "/jobs/..%2Fadmin/cancel",
        "/job-groups/abc%3Fx=1/cancel",
        "/approvals/nodes/abc%3Fx=1/approve",
        "/packages/abc%3Fx=1/approve",
        "/approvals/packages/abc/approve",
    ):
        response = browser.post(path, data={"csrf": token})
        assert response.status_code == 404, path
    assert browser.get("/packages/abc%3Fx=1").status_code == 404


def test_cancel_returns_to_the_filtered_page(browser, direct):
    job = _submit(direct, name="keep-filter")
    browser.signin("root")
    page = browser.get("/jobs?state=queued")
    assert 'name="back" value="/jobs?state=queued"' in page.text
    token = browser.csrf_from(page)
    back = "/jobs?state=queued&before=abc"
    done = browser.post(f"/jobs/{job['id']}/cancel", data={"csrf": token, "back": back})
    assert done.status_code == 303
    assert done.headers["location"] == "/jobs?state=queued&before=abc"


def test_cancel_ignores_a_foreign_back_target(browser, direct):
    browser.signin("root")
    token = browser.csrf_from(browser.get("/jobs"))
    for back in ("https://evil.test/jobs", "//evil.test/jobs", "/nodes", "/jobs?next=//evil.test"):
        job = _submit(direct, name="x")
        done = browser.post(f"/jobs/{job['id']}/cancel", data={"csrf": token, "back": back})
        assert done.status_code == 303
        assert done.headers["location"] == "/jobs", back


def test_cancel_conflict_rerenders_the_page_with_the_controller_message(browser, direct):
    job = _submit(direct, name="twice")
    browser.signin("root")
    token = browser.csrf_from(browser.get("/jobs"))
    first = browser.post(f"/jobs/{job['id']}/cancel", data={"csrf": token})
    assert first.status_code == 303
    second = browser.post(f"/jobs/{job['id']}/cancel", data={"csrf": token})
    assert second.status_code == 409
    assert "The controller refused this" in second.text
    assert "HTTP 409" in second.text
    assert "<h1>Jobs</h1>" in second.text


def test_names_are_not_fetched_for_an_empty_page(browser, monkeypatch):
    browser.signin("root")
    calls = []
    real = admin_api.get

    def spy(api, path, **params):
        calls.append(path)
        return real(api, path, **params)

    monkeypatch.setattr(admin_api, "get", spy)
    assert browser.get("/jobs").status_code == 200
    assert calls == []


def test_unknown_owner_falls_back_to_the_raw_id(browser, direct, monkeypatch):
    job = _submit(direct, name="orphan")
    browser.signin("root")
    monkeypatch.setattr(work, "_owners", lambda api: {})
    page = browser.get("/jobs")
    assert job["owner_id"] in page.text


def test_get_page_builds_the_error_from_the_first_response():
    class Response:
        status_code = 409
        headers: dict = dict()  # noqa: RUF012

    class FakeApi:
        calls = 0

        def _call(self, method, path, **kwargs):
            self.calls += 1
            return Response()

        def _detail(self, response):
            return "nope"

    api = FakeApi()
    with pytest.raises(ClientError) as info:
        admin_api.get_page(api, "/jobs", limit=5)
    assert api.calls == 1
    assert info.value.status == 409 and "nope" in str(info.value)


def test_created_at_is_shown_in_the_short_form(browser, direct):
    _submit(direct, name="when")
    browser.signin("root")
    page = browser.get("/jobs")
    assert re.search(r"<td>\d{4}-\d\d-\d\d \d\d:\d\d UTC</td>", page.text)
    assert "T09:00" not in page.text
