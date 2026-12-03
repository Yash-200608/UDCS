"""Backward-compatible additions to the client used by the web apps: the HTTP status on
errors, a per-request bearer token and a configurable re-login hint."""

from __future__ import annotations

import httpx
import pytest

from udcs_client.api import Api
from udcs_client.output import ClientError

BASE = "https://c/api/v1"


def _http(handler) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(handler), base_url=BASE)


@pytest.mark.parametrize("code", [404, 409, 422, 429, 503])
def test_status_is_carried_on_client_errors(code):
    http = _http(lambda request: httpx.Response(code, json={"detail": "nope"}))
    api = Api(http)
    with pytest.raises(ClientError) as info:
        api.job("j1")
    assert info.value.status == code
    assert info.value.transient is (code == 503)


def test_status_is_none_for_network_errors():
    def handler(request):
        raise httpx.ConnectError("down")

    with pytest.raises(ClientError) as info:
        Api(_http(handler)).me()
    assert info.value.status is None
    assert info.value.transient is True


def test_send_token_adds_bearer_per_request_only():
    seen: list[str | None] = []

    def handler(request):
        seen.append(request.headers.get("Authorization"))
        return httpx.Response(200, json={})

    http = _http(handler)
    a = Api(http, token="udcs_s_a", send_token=True)
    b = Api(http, token="udcs_s_b", send_token=True)
    a.me()
    b.me()
    a.jobs()
    assert seen == ["Bearer udcs_s_a", "Bearer udcs_s_b", "Bearer udcs_s_a"]
    assert "Authorization" not in http.headers


def test_send_token_merges_caller_headers():
    seen: list[httpx.Headers] = []

    def handler(request):
        seen.append(request.headers)
        return httpx.Response(200, json={})

    api = Api(_http(handler), token="udcs_s_a", send_token=True)
    api._call("GET", "/auth/me", headers={"X-Test": "1"})
    assert seen[0]["Authorization"] == "Bearer udcs_s_a"
    assert seen[0]["X-Test"] == "1"


def test_default_api_sends_no_token_and_keeps_cli_wording():
    seen: list[str | None] = []

    def handler(request):
        seen.append(request.headers.get("Authorization"))
        return httpx.Response(401, json={"detail": "x"})

    api = Api(_http(handler), token="udcs_s_x")
    with pytest.raises(ClientError) as info:
        api.me()
    assert seen == [None]
    assert str(info.value) == "not logged in, or the session expired: run `udcs login`"
    assert info.value.status == 401


def test_relogin_hint_is_used():
    http = _http(lambda request: httpx.Response(401, json={"detail": "x"}))
    with pytest.raises(ClientError) as info:
        Api(http, relogin_hint="sign in again").me()
    assert str(info.value).endswith("sign in again")
    assert "udcs login" not in str(info.value)


def test_jobs_page_returns_the_cursor_and_sends_before():
    seen: list[dict] = []

    def handler(request):
        seen.append(dict(request.url.params))
        headers = {"X-Next-Cursor": "abc"} if "before" not in request.url.params else {}
        return httpx.Response(200, json=[{"id": "j"}], headers=headers)

    api = Api(_http(handler))
    jobs, cursor = api.jobs_page(state="failed", limit=1)
    assert jobs == [{"id": "j"}] and cursor == "abc"
    jobs, cursor = api.jobs_page(limit=1, before="abc")
    assert cursor is None
    assert seen == [{"limit": "1", "state": "failed"}, {"limit": "1", "before": "abc"}]


def test_jobs_page_errors_carry_the_status():
    api = Api(_http(lambda request: httpx.Response(422, json={"detail": "invalid cursor"})))
    with pytest.raises(ClientError) as info:
        api.jobs_page(before="x")
    assert info.value.status == 422
