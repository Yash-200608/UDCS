"""/jobs: the job and job-group tables, cancel actions and keyset paging (W4)."""

from __future__ import annotations

import re

import pytest
from fastapi.testclient import TestClient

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
