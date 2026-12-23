from __future__ import annotations

import html
import re
import uuid

from udcs_controller.audit.models import ActorType
from udcs_controller.audit.service import record_event

TARGET = re.compile(r"<td>bulk (bulk-\d+)</td>")
OLDER = re.compile(r'<a rel="next" href="([^"]+)"')


def _seed(controller, clock, count, action="bulk.event"):
    with controller.state.sessionmaker() as db:
        for i in range(count):
            record_event(
                db,
                None,
                now=clock(),  # every event has the very same timestamp
                actor_type=ActorType.SYSTEM,
                action=action,
                target_type="bulk",
                target_id=f"bulk-{i}" if action == "bulk.event" else f"other-{i}",
            )
        db.commit()


def _walk(browser, url):
    seen, pages = [], 0
    while url:
        page = browser.get(url)
        assert page.status_code == 200
        seen += TARGET.findall(page.text)
        pages += 1
        link = OLDER.search(page.text)
        url = html.unescape(link.group(1)) if link else None
    return seen, pages


def test_audit_renders_actor_action_target(browser):
    browser.signin("root")
    browser.post(
        "/users",
        data={
            "csrf": browser.csrf_from(browser.get("/users")),
            "username": "zed",
            "display_name": "Zed",
            "role": "student",
            "password": "a-long-enough-password",
        },
    )
    page = browser.get("/audit")
    assert page.status_code == 200
    assert "<td>root</td>" in page.text  # actor shown by username
    assert "<td>user.created</td>" in page.text
    assert "<td>user " in page.text
    assert "Older" not in page.text


def test_audit_empty_filter_state(browser):
    browser.signin("root")
    page = browser.get("/audit?action=nothing.like.this")
    assert page.status_code == 200
    assert "No events with that action" in page.text


def test_audit_paging_with_equal_timestamps_has_no_gaps_or_duplicates(browser, controller, clock):
    _seed(controller, clock, 120)
    browser.signin("root")  # also records auth.login at the same frozen instant
    seen, pages = _walk(browser, "/audit?action=bulk.event")
    assert pages == 3  # 50 + 50 + 20
    assert len(seen) == 120
    assert len(set(seen)) == 120
    assert set(seen) == {f"bulk-{i}" for i in range(120)}


def test_audit_filter_is_kept_across_pages_and_excludes_others(browser, controller, clock):
    _seed(controller, clock, 60)
    _seed(controller, clock, 10, action="other.event")
    browser.signin("root")
    first = browser.get("/audit?action=bulk.event")
    assert "other.event" not in first.text
    assert "action=bulk.event" in OLDER.search(first.text).group(1)
    seen, _ = _walk(browser, "/audit?action=bulk.event")
    assert len(seen) == len(set(seen)) == 60
    second = browser.get(html.unescape(OLDER.search(first.text).group(1)))
    assert "Newest" in second.text


def test_audit_bad_cursor_shows_controller_error(browser):
    browser.signin("root")
    page = browser.get("/audit?before=" + uuid.uuid4().hex)
    assert page.status_code == 422
    assert "invalid cursor" in page.text


def test_audit_shows_escaped_details(browser, controller, clock):
    with controller.state.sessionmaker() as db:
        record_event(
            db,
            None,
            now=clock(),
            actor_type=ActorType.SYSTEM,
            action="grant.withdrawn",
            target_type="grant",
            target_id="g1",
            details={"reason": "left <b>lab</b>", "n": 3},
        )
        record_event(
            db,
            None,
            now=clock(),
            actor_type=ActorType.SYSTEM,
            action="long.details",
            details={"reason": "x" * 500},
        )
        db.commit()
    browser.signin("root")
    page = browser.get("/audit")
    # keys sorted: PostgreSQL's JSONB does not keep the order they were written in
    assert "n=3 reason=left &lt;b&gt;lab&lt;/b&gt;" in page.text
    assert "<b>lab</b>" not in page.text
    assert "x" * 500 not in page.text and "\u2026" in page.text
