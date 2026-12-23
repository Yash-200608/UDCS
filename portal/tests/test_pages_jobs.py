"""Jobs list, job detail, their live partials and cancelling, via the real controller."""

from __future__ import annotations

import html as htmllib
import re

import pytest

from udcs_client.api import Api
from udcs_client.output import ClientError

POLL = {"X-UDCS-Poll": "1"}
BANNED = re.compile(r"\bstudents?\b|someone is using|user returned|resumes? in\b", re.I)
CHECKSUM = "Checksum matched: every unit accounted for once."


def page(browser, path, status=200, **kwargs):
    response = browser.get(path, **kwargs)
    assert response.status_code == status, response.text
    return response.text


@pytest.fixture
def node(controller, clock, h):
    return h.SimulatedNode(controller, clock, "SIM-01")


def say(node, job_id, *messages):
    """Send agent log lines once (a held report would otherwise repeat them)."""
    held = node.held[job_id]
    held["logs"] = [{"age_seconds": 1, "message": m} for m in messages]
    node._sync(accept=False)
    held["logs"] = []


def running(controller, node, h, name="live one", state="running", units=100):
    job = h.submit_job(controller, "ada", name)
    node.claim()
    node.report(job["id"], state, units)
    return job["id"]


# -- list ----------------------------------------------------------------------------------


def test_list_requires_sign_in(browser):
    assert browser.get("/jobs").status_code == 303


def test_empty_list_links_to_try_the_pool(browser):
    browser.signin("sam")
    text = page(browser, "/jobs")
    assert "No jobs yet" in text and 'href="/pool/try"' in text
    assert 'aria-current="page"' in text


def test_paging_with_older_link(browser, controller, clock, h, monkeypatch):
    from udcs_portal.routes import jobs as routes

    monkeypatch.setattr(routes, "PAGE_SIZE", 2)
    for i in range(5):
        h.submit_job(controller, "ada", f"paged-{i}")
        clock.advance(seconds=1)
    browser.signin("ada")
    seen: list[str] = []
    url, pages = "/jobs", 0
    while url:
        text = page(browser, url)
        seen += re.findall(r"paged-\d", text)
        pages += 1
        match = re.search(r'href="([^"]+)">Older', text)
        url = htmllib.unescape(match.group(1)) if match else None
        assert pages < 6
    assert pages == 3
    assert seen == [f"paged-{i}" for i in (4, 3, 2, 1, 0)]


def test_bad_cursor_starts_again(browser, controller, h):
    h.submit_job(controller, "ada", "x")
    browser.signin("ada")
    response = browser.get("/jobs?before=junk")
    assert response.status_code == 303 and response.headers["location"] == "/jobs"


def test_state_filter(browser, controller, node, h, clock):
    job = h.submit_job(controller, "ada", "all done")["id"]
    clock.advance(seconds=1)  # the node takes the oldest job; a tie would be picked at random
    h.submit_job(controller, "ada", "still queued")
    node.claim()
    node.report(job, "running", 10)
    node.complete(job, 1000)
    browser.signin("ada")
    done = page(browser, "/jobs?state=succeeded")
    assert "all done" in done and "still queued" not in done
    assert "No failed jobs" in page(browser, "/jobs?state=failed")
    both = page(browser, "/jobs?state=bogus")
    assert "all done" in both and "still queued" in both
    assert "<progress" in both and "Untitled" not in both


def test_untitled_and_hostile_names(browser, controller, h):
    h.submit_job(controller, "ada", "")
    h.submit_job(controller, "ada", "<script>alert(1)</script>")
    h.submit_job(controller, "ada", "‮gnp.exe\x07" + "y" * 110)
    browser.signin("ada")
    text = page(browser, "/jobs")
    assert "Untitled CPU job" in text
    assert "<script>alert(1)" not in text and "&lt;script&gt;" in text
    assert "‮" not in text and "\x07" not in text and "y" * 90 not in text


# -- detail --------------------------------------------------------------------------------


def test_detail_queued(browser, controller, h):
    job = h.submit_job(controller, "ada", "wait for me")["id"]
    browser.signin("ada")
    text = page(browser, f"/jobs/{job}")
    assert "wait for me" in text and "Queued" in text and 'class="steps"' in text
    assert f'hx-get="/jobs/{job}/partials/journey"' in text
    assert "Cancel job" in text and 'id="cancel-dialog"' in text
    assert "step__pulse" not in text and "is-live" not in text
    assert "submitted" in text  # the log


def test_detail_running_is_live_and_throttled_too(browser, controller, node, h):
    job = running(controller, node, h)
    browser.signin("ada")
    text = page(browser, f"/jobs/{job}")
    assert "is-live" in text and "step__pulse" in text and "Running" in text
    assert "As last reported by the lab machine" in text
    # Only live work so far: the legend names "Working now", not finished "Worked".
    assert "Working now" in text and ">Worked<" not in text
    node.report(job, "throttled", 200)
    text = page(browser, f"/jobs/{job}")
    assert "Reduced speed" in text and "is-live" in text


def test_detail_paused_has_founder_wording_and_no_motion(browser, controller, node, h):
    job = running(controller, node, h)
    say(node, job, "started (cpu)", "paused")
    node.report(job, "paused", 300)
    browser.signin("ada")
    text = page(browser, f"/jobs/{job}")
    assert "Paused on the lab machine" in text
    assert "designed to continue on its own" in text
    assert "This is still being validated on lab machines." in text
    assert "step__pulse" not in text and "is-live" not in text
    assert "<details" in text and "Why?" in text
    assert 'class="strip"' in text and 'role="img"' in text and "seg--paused" in text


def test_detail_evicted_shows_stopped_break(browser, controller, node, h):
    job = running(controller, node, h)
    say(node, job, "started (cpu)", "evicting:memory_critical", "evicted_checkpointed")
    node.report(job, "evicted", 300)
    browser.signin("ada")
    text = page(browser, f"/jobs/{job}")
    assert "Stopped for now" in text and "seg--stopped" in text
    assert "step__pulse" not in text


def test_detail_requeued_after_lost_lease(browser, controller, node, clock, h):
    job = running(controller, node, h)
    clock.advance(minutes=5)  # the lab machine stopped reporting
    browser.signin("ada")
    text = page(browser, f"/jobs/{job}")
    assert "Queued" in text and "requeued" in text
    assert re.search(r"Requeues</dt>\s*<dd>1</dd>", text)


def test_detail_succeeded_result_panel(browser, controller, node, h):
    job = running(controller, node, h)
    node.complete(job, 1000)
    browser.signin("ada")
    text = page(browser, f"/jobs/{job}")
    assert "Succeeded" in text and CHECKSUM in text
    assert "1,000 units counted" in text
    assert re.search(r"<details[^>]*>\s*<summary>What this does and does not show", text)
    assert "does not prove" in text
    assert "hx-get" not in text.split('id="job-logs"')[0]  # finished: no polling
    assert "is-live" not in text
    assert "shield" not in text and "seal" not in text.lower()


def test_result_conflict_is_handled(browser, controller, node, h, monkeypatch):
    job = running(controller, node, h)
    node.complete(job, 1000)

    def conflict(self, job_id):
        raise ClientError("no result", status=409)

    monkeypatch.setattr(Api, "result", conflict)
    browser.signin("ada")
    text = page(browser, f"/jobs/{job}")
    assert "No result is available for this job." in text and "units counted" not in text


def test_detail_failed(browser, controller, node, h):
    job = running(controller, node, h)
    for attempt in range(3):  # a catalog job is retried until it has failed three times
        node.report(job, "failed", 5, error="boom")
        if attempt < 2:
            node.held.clear()
            node.claim()
            node.report(job, "running", 5)
    browser.signin("ada")
    text = page(browser, f"/jobs/{job}")
    assert "Failed" in text and "step--failed" in text
    assert CHECKSUM not in text


def test_detail_cancelled(browser, controller, h):
    job = h.submit_job(controller, "ada", "drop me")["id"]
    h.api_client(controller, "ada").post(f"/jobs/{job}/cancel")
    browser.signin("ada")
    text = page(browser, f"/jobs/{job}")
    assert "Cancelled" in text and "step--cancelled" in text
    assert "Cancel job" not in text and 'id="cancel-dialog"' not in text


def test_logs_failure_still_renders(browser, controller, node, h, monkeypatch):
    job = running(controller, node, h)

    def down(self, *args, **kwargs):
        raise ClientError("down", transient=True, status=503)

    monkeypatch.setattr(Api, "logs", down)
    browser.signin("ada")
    text = page(browser, f"/jobs/{job}")
    assert "Running" in text and "could not be loaded" in text


def test_other_users_job_and_junk_ids_are_404(browser, controller, h):
    job = h.submit_job(controller, "sam", "private")["id"]
    browser.signin("ada")
    for path in (
        f"/jobs/{job}",
        f"/jobs/{job}/partials/journey",
        f"/jobs/{job}/partials/logs",
        f"/jobs/{job}/cancel",
        "/jobs/not-a-uuid",
        "/jobs/not-a-uuid/partials/logs",
        "/jobs/00000000-0000-0000-0000-000000000000",
    ):
        response = browser.get(path)
        assert response.status_code == 404, path
        assert "private" not in response.text
    posted = browser.post(
        f"/jobs/{job}/cancel", data={"csrf": browser.csrf_from(browser.get("/jobs"))}
    )
    assert posted.status_code == 404
    assert browser.post("/jobs/not-a-uuid/cancel", data={"csrf": "x"}).status_code in (403, 404)
    state = h.api_client(controller, "sam").get(f"/jobs/{job}").json()["state"]
    assert state == "queued"


# -- cancel --------------------------------------------------------------------------------


def test_cancel_flow(browser, controller, h):
    job = h.submit_job(controller, "ada", "cancel me")["id"]
    browser.signin("ada")
    confirm = page(browser, f"/jobs/{job}/cancel")
    assert f'action="/jobs/{job}/cancel"' in confirm and "cancel me" in confirm
    token = browser.csrf_from(browser.get(f"/jobs/{job}"))
    assert browser.post(f"/jobs/{job}/cancel", data={}).status_code == 403  # no token
    assert h.api_client(controller, "ada").get(f"/jobs/{job}").json()["state"] == "queued"
    done = browser.post(f"/jobs/{job}/cancel", data={"csrf": token})
    assert done.status_code == 303 and done.headers["location"] == f"/jobs/{job}?notice=cancelled"
    text = page(browser, done.headers["location"])
    assert "Job cancelled." in text and "Cancelled" in text
    again = browser.post(f"/jobs/{job}/cancel", data={"csrf": token})
    assert again.status_code == 409
    assert "This job has already finished." in again.text and 'role="alert"' in again.text
    assert "already finished" in page(browser, f"/jobs/{job}/cancel")


def test_notice_param_is_a_whitelist(browser, controller, h):
    job = h.submit_job(controller, "ada", "n")["id"]
    browser.signin("ada")
    assert "evil" not in page(browser, f"/jobs/{job}?notice=evil")


# -- partials ------------------------------------------------------------------------------


def test_journey_partial_polls_then_stops_at_terminal(browser, controller, node, h):
    job = running(controller, node, h)
    browser.signin("ada")
    delays = []
    for _ in range(3):
        text = page(browser, f"/jobs/{job}/partials/journey", headers=POLL)
        assert "<html" not in text and 'id="job-live"' in text
        delays.append(float(re.search(r"load delay:([\d.]+)s", text).group(1)))
    assert delays[0] < delays[1] < delays[2]
    node.report(job, "running", 500)
    reset = page(browser, f"/jobs/{job}/partials/journey", headers=POLL)
    assert float(re.search(r"load delay:([\d.]+)s", reset).group(1)) <= 2.4
    node.complete(job, 1000)
    response = browser.get(f"/jobs/{job}/partials/journey", headers=POLL)
    assert response.status_code == 286
    assert "Succeeded" in response.text and CHECKSUM in response.text
    assert "hx-get" not in response.text
    assert "no-store" in response.headers["cache-control"]


def test_logs_partial_appends_only_new_rows(browser, controller, node, h):
    job = running(controller, node, h)
    say(node, job, "started (cpu)")
    browser.signin("ada")
    first = page(browser, f"/jobs/{job}")
    after = int(re.search(r"partials/logs\?after=(\d+)", first).group(1))
    assert after > 0 and 'hx-swap="outerHTML"' in first
    say(node, job, "line two <b>x</b>")
    text = page(browser, f"/jobs/{job}/partials/logs?after={after}", headers=POLL)
    assert "line two &lt;b&gt;x&lt;/b&gt;" in text and "<b>x" not in text
    assert "started (cpu)" not in text and "submitted" not in text
    assert text.count('class="logrow ') == 1
    assert f"after={after}" not in text and 'hx-trigger="load delay:' in text
    assert "Lab machine" in text


def test_logs_partial_286_once_terminal_and_drained(browser, controller, node, h):
    job = running(controller, node, h)
    node.complete(job, 1000)
    browser.signin("ada")
    last = max(r["id"] for r in h.api_client(controller, "ada").get(f"/jobs/{job}/logs").json())
    drained = browser.get(f"/jobs/{job}/partials/logs?after={last}", headers=POLL)
    assert drained.status_code == 286 and drained.text == ""
    rest = browser.get(f"/jobs/{job}/partials/logs?after=0", headers=POLL)
    assert rest.status_code == 200 and "submitted" in rest.text


def test_attempt_dividers(browser, controller, node, clock, h):
    job = running(controller, node, h)
    clock.advance(minutes=5)
    browser.signin("ada")
    page(browser, f"/jobs/{job}")  # reaps the lease: attempt 1 is requeued
    node.held.clear()
    node.claim()
    node.report(job, "running", 10)
    text = page(browser, f"/jobs/{job}")
    assert "Attempt 2" in text and 'class="logdiv"' in text


def test_hostile_log_lines_are_escaped(browser, controller, node, h):
    job = running(controller, node, h)
    say(node, job, "<script>alert(2)</script>", "‮evil\x07" + "z" * 190)
    browser.signin("ada")
    for text in (
        page(browser, f"/jobs/{job}"),
        page(browser, f"/jobs/{job}/partials/logs?after=0", headers=POLL),
    ):
        assert "<script>alert(2)" not in text and "&lt;script&gt;" in text
        assert "‮" not in text and "\x07" not in text


def test_poll_requests_do_not_refresh_idle(browser, controller, node, clock, h):
    job = running(controller, node, h)
    browser.signin("ada")
    clock.advance(minutes=20)
    assert browser.get(f"/jobs/{job}/partials/journey", headers=POLL).status_code == 200
    assert browser.get(f"/jobs/{job}/partials/logs", headers=POLL).status_code == 200
    clock.advance(minutes=11)
    assert browser.get(f"/jobs/{job}").status_code == 303


def test_partials_need_sign_in(browser, controller, h):
    job = h.submit_job(controller, "ada", "x")["id"]
    for path in (f"/jobs/{job}/partials/journey", f"/jobs/{job}/partials/logs"):
        assert browser.get(path).status_code == 303


# -- copy and identity ---------------------------------------------------------------------


def test_no_banned_words_and_no_node_identity(browser, controller, node, h):
    job = running(controller, node, h, "who runs me")
    say(node, job, "started (cpu)", "paused")
    node.report(job, "paused", 50)
    node_id = (
        h.api_client(controller, "admin").get("/jobs", params={"all": "true"}).json()[0]["node_id"]
    )
    assert node_id
    browser.signin("ada")
    paths = [
        "/jobs",
        f"/jobs/{job}",
        f"/jobs/{job}/cancel",
        f"/jobs/{job}/partials/journey",
        f"/jobs/{job}/partials/logs?after=0",
    ]
    for path in paths:
        text = page(browser, path, headers=POLL)
        assert node_id not in text, path
        for forbidden in ("SIM-", "SIM-LAB", "hostname", "node_id"):
            assert forbidden not in text, (path, forbidden)
        assert not BANNED.findall(text), path
        assert "successfully" not in text.lower() and "please" not in text.lower()
        assert "!" not in text.replace("<!doctype html>", "")
