"""The e2e controller reports what it was doing when a request is slow or times out.

CI once lost an e2e setup to a bare `httpx.ReadTimeout` with nothing in the log to
say where the request was. These tests pin the report that the fixtures print then.
"""

from __future__ import annotations

import asyncio
import time

import httpx
import pytest

pytestmark = pytest.mark.e2e


def _client(controller, timeout: float = 5.0) -> httpx.Client:
    return httpx.Client(base_url=controller.url, verify=str(controller.ca_file), timeout=timeout)


def test_a_timed_out_request_reports_the_server_state(controller_factory, capsys):
    controller = controller_factory(tokens=0, slow_after=0.3)

    def stuck_in_a_worker_thread():
        time.sleep(2)

    controller.app.add_api_route("/test-stuck", stuck_in_a_worker_thread)

    with _client(controller, timeout=1) as http, pytest.raises(httpx.ReadTimeout):
        http.get("/test-stuck")

    report = capsys.readouterr().err
    assert "slow request: GET /test-stuck" in report
    assert "stuck_in_a_worker_thread" in report  # where the server was
    assert "event loop answered" in report
    assert "our_state=SEND_RESPONSE" in report  # the connection it was serving
    # What the request's task is waiting on, down the whole chain of awaits.
    assert "run_asgi:" in report and "run_sync:" in report
    assert "pytest_runtest_protocol" not in report  # only the innermost frames


def test_a_blocked_event_loop_is_reported_as_such(controller_factory, capsys):
    controller = controller_factory(tokens=0, slow_after=0.3)

    async def blocks_the_event_loop():
        time.sleep(3)

    controller.app.add_api_route("/test-blocked", blocks_the_event_loop)

    with _client(controller, timeout=2) as http, pytest.raises(httpx.ReadTimeout):
        http.get("/test-blocked")

    report = capsys.readouterr().err
    assert "event loop did not answer" in report
    assert "blocks_the_event_loop" in report


def test_a_slow_request_that_succeeds_is_named_in_a_warning(controller_factory):
    controller = controller_factory(tokens=0, slow_after=0.2)

    async def merely_slow():
        await asyncio.sleep(0.5)

    controller.app.add_api_route("/test-slow", merely_slow)

    with _client(controller) as http, pytest.warns(UserWarning, match="GET /test-slow took"):
        assert http.get("/test-slow").status_code == 200


def test_a_fast_request_reports_nothing(controller_factory, capsys, recwarn):
    controller = controller_factory(tokens=0, slow_after=2)

    with _client(controller) as http:
        assert http.get("/openapi.json").status_code in (200, 404)

    assert "slow request" not in capsys.readouterr().err
    assert not [w for w in recwarn if "slow request" in str(w.message)]


def test_a_report_is_kept_as_a_file_when_the_request_succeeds(
    controller_factory, tmp_path, monkeypatch
):
    reports = tmp_path / "reports"  # not there yet: the fixture makes it
    monkeypatch.setenv("UDCS_E2E_REPORT_DIR", str(reports))
    controller = controller_factory(tokens=0, slow_after=0.2)

    async def merely_slow():
        await asyncio.sleep(0.5)

    controller.app.add_api_route("/test-kept", merely_slow)

    with _client(controller) as http, pytest.warns(UserWarning):
        assert http.get("/test-kept").status_code == 200

    (kept,) = reports.iterdir()
    report = kept.read_text(encoding="utf-8")
    assert "test_a_report_is_kept_as_a_file_when_the_request_succeeds" in report
    assert "slow request: GET /test-kept" in report
    assert "merely_slow" in report
    assert "GET /test-kept ended after" in report and "status 200" in report
