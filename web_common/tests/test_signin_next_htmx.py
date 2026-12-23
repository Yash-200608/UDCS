"""An expired-session poll returns the browser to the page it was on, not the fragment."""

from __future__ import annotations

from urllib.parse import parse_qs, urlsplit

import pytest

HX = {"HX-Request": "true"}
OWN = "https://portal.test"


def next_for(browser, current: str | None) -> str | None:
    headers = dict(HX)
    if current is not None:
        headers["HX-Current-URL"] = current
    response = browser.get("/jobs", headers=headers)
    assert response.status_code == 200
    target = urlsplit(response.headers["hx-redirect"])
    assert target.path == "/signin"
    return parse_qs(target.query).get("next", [None])[0]


@pytest.mark.parametrize(
    ("current", "expected"),
    [
        (f"{OWN}/jobs/abc-123", "/jobs/abc-123"),
        (f"{OWN}/jobs/abc-123?x=1", "/jobs/abc-123?x=1"),
        (f"{OWN}/jobs/abc-123/partials/journey", "/jobs/abc-123"),
        (f"{OWN}/partials/work", None),
        (f"{OWN}/partials/pool", None),
        (f"{OWN}/", None),
        ("https://evil.test/jobs/abc", None),
        ("http://portal.test/jobs/abc", None),
        (f"{OWN}.evil.test/jobs/abc", None),
        (f"{OWN}//evil.test", None),
        ("not a url", None),
        (None, None),
    ],
)
def test_htmx_next_from_current_url(browser, current, expected):
    assert next_for(browser, current) == expected


def test_plain_navigation_still_uses_the_request_path(browser):
    response = browser.get("/jobs")
    assert parse_qs(urlsplit(response.headers["location"]).query) == {"next": ["/jobs"]}
