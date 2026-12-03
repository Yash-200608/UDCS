"""Home and its partials, driven through the real in-process controller."""

from __future__ import annotations

import re

import pytest

from udcs_client.api import Api
from udcs_client.output import ClientError

POLL = {"X-UDCS-Poll": "1"}
BANNED = re.compile(r"\bstudents?\b|someone is using|user returned|resumes? in\b", re.I)
SUPPRESSED = "Pool activity appears once at least 5 computers report"


def page(browser, path="/", **kwargs):
    response = browser.get(path, **kwargs)
    assert response.status_code == 200, response.text
    return response.text


def cubes(html: str, status: str | None = None) -> int:
    return len(re.findall(rf'<g class="cube cube--{status or "[a-z]+"}">', html))


@pytest.fixture
def fleet(controller, clock, h):
    def _make(count: int = 1):
        return [h.SimulatedNode(controller, clock, f"SIM-{i:02d}") for i in range(1, count + 1)]

    return _make


def test_home_requires_sign_in(browser):
    response = browser.get("/")
    assert response.status_code == 303
    assert response.headers["location"].startswith("/signin")


def test_empty_state_for_a_student_with_no_jobs_and_no_pool(browser):
    browser.signin("sam")
    html = page(browser)
    assert "Run a demo job" in html
    assert 'href="/pool/try"' in html
    assert "No lab computers have joined the pool yet" in html
    assert 'role="img"' in html and "<svg" in html  # the empty platform is still drawn
    assert cubes(html) == 0
    assert "pool-link--live" not in html


def test_nav_has_the_destinations_and_a_muted_projects(browser):
    browser.signin("ada")
    html = page(browser)
    for href in ('href="/"', 'href="/jobs"', 'href="/pool/try"', 'href="/data"', 'href="/account"'):
        assert href in html
    assert "Try the pool" in html
    assert re.search(r"is-soon[^>]*>Projects <span class=\"tag\">Soon</span>", html)
    assert 'aria-current="page"' in html


@pytest.mark.parametrize("count", [1, 3])
def test_hero_has_one_cube_per_computer(browser, fleet, count):
    fleet(count)
    browser.signin("ada")
    html = page(browser)
    assert cubes(html, "online") == count
    assert cubes(html) == count
    expected = "1 lab computer is pooled" if count == 1 else f"{count} lab computers are pooled"
    assert expected in html
    assert f"{count} lab computer" in html  # the text alternative matches the numbers
    assert "<title" in html and "<desc" in html
    assert "Blocks show counts, not physical machines or their locations." in html
    assert "pool-link--live" not in html  # no jobs of mine: no cyan link


def test_journey_cards_for_jobs_in_several_states(browser, controller, fleet, h):
    [node] = fleet(1)
    ids = []
    for name in ("running one", "paused one", "done one"):
        ids.append(h.submit_job(controller, "ada", name)["id"])
        node.claim()
    running, paused, done = ids
    node.report(running, "throttled", 100)
    node.report(paused, "paused", 50)
    node.report(done, "running", 10)
    node.complete(done, 1000)
    browser.signin("ada")
    html = page(browser)
    assert "running one" in html and "paused one" in html and "done one" in html
    assert "Reduced speed" in html and "Paused" in html and "Succeeded" in html
    assert f'href="/jobs/{running}"' in html
    assert html.count("<progress") == 3
    assert "Paused on the lab machine" in html
    assert "pool-link--live" in html  # one of my jobs is running (throttled counts)
    assert not BANNED.findall(html)
    assert "!" not in html.replace("<!doctype html>", "")


def test_cyan_link_follows_only_my_live_job(browser, controller, fleet, h, clock):
    [node] = fleet(1)
    job = h.submit_job(controller, "ada", "linked")
    node.claim()
    node.report(job["id"], "paused", 5)
    browser.signin("ada")
    assert "pool-link--live" not in page(browser)  # paused: not live
    node.report(job["id"], "running", 20)
    assert "pool-link--live" in page(browser)
    assert "Your work is running in the pool" in page(browser)
    clock.advance(minutes=2)  # the report is now stale: no cyan and no motion
    node.heartbeat()
    assert "pool-link--live" not in page(browser, headers=POLL)


def test_someone_elses_running_job_does_not_light_my_link(browser, controller, fleet, h):
    [node] = fleet(1)
    job = h.submit_job(controller, "sam", "not mine")
    node.claim()
    node.report(job["id"], "running", 20)
    browser.signin("ada")
    html = page(browser)
    assert "pool-link--live" not in html
    assert "not mine" not in html


def test_suppressed_activity_tiles_use_the_g1_copy(browser, fleet):
    fleet(1)
    browser.signin("ada")
    html = page(browser)
    assert SUPPRESSED in html
    assert html.count(SUPPRESSED) == 1
    assert "Hidden on small pools" in html
    assert "about 0%" not in html and "% in use" not in html
    for label in ("Processor cores", "Free memory", "GPUs"):
        assert label in html


def test_partials_are_fragments_that_keep_polling(browser, controller, fleet, h):
    fleet(1)
    h.submit_job(controller, "ada", "poll me")
    browser.signin("ada")
    pool = page(browser, "/partials/pool", headers=POLL)
    work = page(browser, "/partials/work", headers=POLL)
    assert "<html" not in pool and "<html" not in work
    assert 'id="home-pool"' in pool and 'hx-trigger="load delay:30s, udcs:retry"' in pool
    assert 'id="home-work"' in work and "poll me" in work
    for fragment in (pool, work):
        assert """hx-headers='{"X-UDCS-Poll": "1"}'""" in fragment
    assert re.search(r'hx-trigger="load delay:\d+(\.\d+)?s, udcs:retry"', work)
    assert "no-store" in browser.get("/partials/pool", headers=POLL).headers["cache-control"]


def test_work_poll_backs_off_while_nothing_changes(browser, portal_app):
    browser.signin("ada")
    delays = []
    for _ in range(4):
        html = page(browser, "/partials/work", headers=POLL)
        delays.append(float(re.search(r"load delay:([\d.]+)s", html).group(1)))
    assert delays[0] < delays[1] < delays[2] < delays[3]
    sid = browser.client.cookies.get(portal_app.state.settings.cookie_name)
    session = portal_app.state.store.get(sid, portal_app.state.clock(), touch=False)
    assert list(session.poll) == ["home-work"]


def test_work_poll_resets_when_a_job_changes(browser, controller, fleet, h):
    [node] = fleet(1)
    job = h.submit_job(controller, "ada", "moving")
    browser.signin("ada")
    for _ in range(3):
        page(browser, "/partials/work", headers=POLL)
    node.claim()
    node.report(job["id"], "running", 10)
    html = page(browser, "/partials/work", headers=POLL)
    delay = float(re.search(r"load delay:([\d.]+)s", html).group(1))
    assert delay <= 2.4  # back at the first step (2 s, plus up to 20% jitter)


def test_poll_requests_do_not_refresh_the_idle_timer(browser, clock):
    browser.signin("ada")
    clock.advance(minutes=20)
    assert browser.get("/partials/work", headers=POLL).status_code == 200
    assert browser.get("/partials/pool", headers=POLL).status_code == 200
    clock.advance(minutes=11)
    assert browser.get("/").status_code == 303


def test_ordinary_requests_do_refresh_the_idle_timer(browser, clock):
    browser.signin("ada")
    clock.advance(minutes=20)
    assert browser.get("/").status_code == 200
    clock.advance(minutes=11)
    assert browser.get("/").status_code == 200


def test_an_expired_session_poll_asks_htmx_for_a_full_navigation(browser, clock):
    browser.signin("ada")
    clock.advance(minutes=31)
    response = browser.get("/partials/work", headers={**POLL, "HX-Request": "true"})
    assert response.headers["hx-redirect"].startswith("/signin")


def test_no_node_identity_anywhere_in_portal_html(browser, controller, fleet, h):
    [node] = fleet(1)
    job = h.submit_job(controller, "ada", "who runs me")
    node.claim()
    node.report(job["id"], "running", 10)
    node_id = (
        h.api_client(controller, "admin").get("/jobs", params={"all": "true"}).json()[0]["node_id"]
    )
    assert node_id  # the controller does return it to an administrator
    browser.signin("ada")
    for path in ("/", "/partials/pool", "/partials/work"):
        html = page(browser, path, headers=POLL)
        assert node_id not in html
        for forbidden in ("SIM-", "hostname", "node_id", "SIM-LAB"):
            assert forbidden not in html, (path, forbidden)


def test_hostile_job_names_are_escaped(browser, controller, h):
    h.submit_job(controller, "ada", "<script>alert(1)</script>")
    h.submit_job(controller, "ada", "x" * 120)
    h.submit_job(controller, "ada", "‮gnp.exe\x07\x1b[31m")
    browser.signin("ada")
    for html in (page(browser), page(browser, "/partials/work", headers=POLL)):
        assert "<script>alert(1)" not in html
        assert "&lt;script&gt;" in html
        assert "‮" not in html and "\x07" not in html and "\x1b" not in html
        assert "x" * 100 not in html  # clipped


def test_summary_failure_still_renders_with_a_notice(browser, monkeypatch, controller, h):
    h.submit_job(controller, "ada", "still here")

    def fail(self: Api) -> dict:
        raise ClientError("down", transient=True, status=503)

    monkeypatch.setattr(Api, "resources_summary", fail)
    browser.signin("ada")
    html = page(browser)
    assert "The pool summary could not be loaded" in html
    assert "Pool status is not available right now" in html
    assert "still here" in html
    assert 'class="iso"' not in html
    assert "Not available right now" in html  # the tiles say so rather than invent numbers
    assert page(browser, "/partials/pool", headers=POLL)


def test_jobs_or_logs_failure_does_not_break_home(browser, monkeypatch, controller, fleet, h):
    [node] = fleet(1)
    job = h.submit_job(controller, "ada", "no logs")
    node.claim()
    node.report(job["id"], "running", 10)

    def no_logs(self: Api, *args, **kwargs):
        raise ClientError("down", transient=True, status=503)

    monkeypatch.setattr(Api, "logs", no_logs)
    browser.signin("ada")
    html = page(browser)
    assert "no logs" in html
    monkeypatch.setattr(Api, "jobs", no_logs)
    html = page(browser)
    assert "Your jobs could not be loaded right now" in html


def test_controller_unauthorised_ends_the_session_on_a_poll(browser, monkeypatch):
    browser.signin("ada")

    def revoked(self: Api) -> dict:
        raise ClientError("not logged in", status=401)

    monkeypatch.setattr(Api, "resources_summary", revoked)
    response = browser.get("/partials/pool", headers={**POLL, "HX-Request": "true"})
    assert response.headers["hx-redirect"].startswith("/signin")
