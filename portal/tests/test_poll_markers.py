"""Every polling element can recover from a failed poll (honesty rule H8): data-poll,
a udcs:retry trigger and a pre-rendered hidden note inside its region."""

from __future__ import annotations

import re

import pytest

POLL = {"X-UDCS-Poll": "1"}


def page(browser, path="/", **kwargs):
    response = browser.get(path, **kwargs)
    assert response.status_code == 200, response.text
    return response.text


@pytest.fixture
def node(controller, clock, h):
    return h.SimulatedNode(controller, clock, "SIM-01")


def running(controller, node, h):
    job = h.submit_job(controller, "ada", "live one")
    node.claim()
    node.report(job["id"], "running", 100)
    return job["id"]


ELEMENT = re.compile(r"<[a-z]+\b[^>]*\bhx-get=[^>]*>")
NOTE = 'class="poll-stale" hidden>Live updates stopped. Reload to see the current state.</p>'


def assert_recoverable(html: str, expected: int) -> None:
    elements = ELEMENT.findall(html)
    assert len(elements) == expected, elements
    for tag in elements:
        assert "data-poll" in tag, tag
        trigger = re.search(r'hx-trigger="([^"]*)"', tag)
        assert trigger and "udcs:retry" in trigger.group(1), tag
    assert html.count(NOTE) == expected


def test_home_regions_are_recoverable(browser, controller, node, h):
    h.submit_job(controller, "ada", "poll me")
    browser.signin("ada")
    assert_recoverable(page(browser), 2)
    assert_recoverable(page(browser, "/partials/pool", headers=POLL), 1)
    assert_recoverable(page(browser, "/partials/work", headers=POLL), 1)


def test_job_live_and_logs_are_recoverable(browser, controller, node, h):
    job = running(controller, node, h)
    browser.signin("ada")
    assert_recoverable(page(browser, f"/jobs/{job}"), 2)
    assert_recoverable(page(browser, f"/jobs/{job}/partials/journey", headers=POLL), 1)
    assert_recoverable(page(browser, f"/jobs/{job}/partials/logs?after=0", headers=POLL), 1)


def test_finished_job_has_no_polling_and_no_note(browser, controller, h):
    job = h.submit_job(controller, "ada", "drop me")["id"]
    h.api_client(controller, "ada").post(f"/jobs/{job}/cancel")
    browser.signin("ada")
    text = page(browser, f"/jobs/{job}")
    assert "hx-get" not in text and "poll-stale" not in text
    assert "Cancelled by you" in text


def test_agent_paths_are_redacted_in_the_log(browser, controller, node, h):
    job = running(controller, node, h)
    held = node.held[job]
    msg = "start_failed: denied: 'C:\\ProgramData\\UDCS\\work'"
    held["logs"] = [{"age_seconds": 1, "message": msg}]
    node._sync(accept=False)
    held["logs"] = []
    browser.signin("ada")
    text = page(browser, f"/jobs/{job}")
    assert "ProgramData" not in text and "&lt;path&gt;" in text


# -- poll rate limit and pool fan-out -----------------------------------------------------

POLL_ROUTES = ("/partials/pool", "/partials/work")


@pytest.mark.parametrize("path", POLL_ROUTES)
def test_back_to_back_polls_get_429(browser, path):
    browser.signin("ada")
    codes = [browser.get(path, headers=POLL).status_code for _ in range(20)]
    assert 429 in codes and codes[0] == 200
    limited = next(r for r in browser.responses if r.status_code == 429)
    assert limited.content == b"" and limited.headers["cache-control"] == "no-store"


def test_job_partials_are_rate_limited(browser, controller, node, h):
    job = running(controller, node, h)
    browser.signin("ada")
    for suffix in ("journey", "logs?after=0"):
        codes = [
            browser.get(f"/jobs/{job}/partials/{suffix}", headers=POLL).status_code
            for _ in range(20)
        ]
        assert 429 in codes, suffix
        browser.client.cookies.clear()
        browser.signin("ada")


@pytest.mark.parametrize("path", POLL_ROUTES)
def test_paced_polls_never_get_429(browser, clock, path):
    browser.signin("ada")
    for _ in range(20):
        assert browser.get(path, headers=POLL).status_code == 200
        clock.advance(seconds=1)


def test_pool_partial_asks_the_controller_only_for_what_it_shows(browser, portal_app):
    browser.signin("ada")
    calls: list[str] = []
    hooks = portal_app.state.http.event_hooks
    hooks["request"] = [lambda r: calls.append(f"{r.url.path}?{r.url.query.decode()}")]
    assert browser.get("/partials/pool", headers=POLL).status_code == 200
    assert len(calls) == 2, calls
    assert any(c.startswith("/api/v1/resources/summary") for c in calls), calls
    assert any(c.startswith("/api/v1/jobs?") and "state=running" in c for c in calls), calls
