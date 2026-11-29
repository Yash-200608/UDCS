"""G3: keyset paging of GET /jobs and GET /admin/audit-events.

The clock is frozen, so every row of a burst shares one created_at and the id tie-break
alone orders the page boundary. Bodies stay bare lists; the cursor travels in headers.
"""

from __future__ import annotations

import base64
import json
import uuid
from datetime import UTC, datetime, timedelta, timezone
from urllib.parse import parse_qs, urlsplit

import pytest
import sqlalchemy as sa
from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext

from udcs_controller.auth.permissions import Role
from udcs_controller.core.cursor import decode_cursor, encode_cursor, keyset_before
from udcs_controller.database import registry  # noqa: F401
from udcs_controller.database.base import Base
from udcs_controller.database.migrate import alembic_config

API = "/api/v1"


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


# Valid ISO 8601 that can't be normalised to UTC: astimezone() raises OverflowError.
EXTREME_TIMESTAMPS = ("0001-01-01T00:00:00+14:00", "9999-12-31T23:59:59-14:00")


def _submit_many(client, headers, count):
    ids = []
    for _ in range(count):
        response = client.post(
            f"{API}/jobs", headers=headers, json={"kind": "cpu", "total_units": 5}
        )
        assert response.status_code == 201, response.text
        ids.append(response.json()["id"])
    return ids


def _walk(client, url, headers, params):
    """Follow X-Next-Cursor until it stops; returns (pages, all rows)."""
    pages, params = [], dict(params)
    while True:
        response = client.get(url, headers=headers, params=params)
        assert response.status_code == 200, response.text
        pages.append(response)
        cursor = response.headers.get("X-Next-Cursor")
        if cursor is None:
            break
        params["before"] = cursor
        assert len(pages) < 50, "paging did not terminate"
    return pages, [row for page in pages for row in page.json()]


def test_jobs_keyset_pages_without_gaps_or_duplicates_under_equal_timestamps(
    client, student_headers
):
    ids = _submit_many(client, student_headers, 25)  # frozen clock: one created_at for all
    pages, rows = _walk(client, f"{API}/jobs", student_headers, {"limit": 10})
    assert [len(p.json()) for p in pages] == [10, 10, 5]
    got = [r["id"] for r in rows]
    assert len(got) == len(set(got)) == 25  # no duplicates
    assert set(got) == set(ids)  # no gaps
    assert len({r["created_at"] for r in rows}) == 1  # the boundary really was a tie
    assert got == sorted(got, key=uuid.UUID, reverse=True)  # id-descending within the tie


def test_jobs_keyset_pages_across_distinct_and_equal_timestamps(client, student_headers, clock):
    ids = []
    for _ in range(4):  # 4 bursts of 6, a page of 5 always straddles a tie
        ids += _submit_many(client, student_headers, 6)
        clock.advance(seconds=1)
    _, rows = _walk(client, f"{API}/jobs", student_headers, {"limit": 5})
    assert sorted(r["id"] for r in rows) == sorted(ids)
    stamps = [r["created_at"] for r in rows]
    assert stamps == sorted(stamps, reverse=True)


def test_next_link_keeps_other_query_parameters(client, student_headers):
    _submit_many(client, student_headers, 3)
    response = client.get(
        f"{API}/jobs", headers=student_headers, params={"limit": 2, "state": "queued"}
    )
    link = response.headers["Link"]
    assert link.endswith('>; rel="next"') and link.startswith("<")
    target = urlsplit(link[1 : link.index(">")])
    query = parse_qs(target.query)
    assert target.path == f"{API}/jobs"
    assert query == {
        "limit": ["2"],
        "state": ["queued"],
        "before": [response.headers["X-Next-Cursor"]],
    }
    follow = client.get(target.path, headers=student_headers, params=query)
    assert follow.status_code == 200 and len(follow.json()) == 1


def test_audit_keyset_pages_without_gaps_or_duplicates(client, student_headers, admin_headers):
    _submit_many(client, student_headers, 25)  # 25 job.submitted events at one instant
    everything = client.get(
        f"{API}/admin/audit-events", headers=admin_headers, params={"limit": 500}
    )
    assert everything.status_code == 200 and "X-Next-Cursor" not in everything.headers
    expected = [e["id"] for e in everything.json()]
    assert len(expected) >= 25

    pages, rows = _walk(client, f"{API}/admin/audit-events", admin_headers, {"limit": 7})
    got = [r["id"] for r in rows]
    assert got == expected  # same rows, same order, no gaps, no duplicates
    assert len(got) == len(set(got))
    assert len(pages) == -(-len(expected) // 7)


def test_audit_paging_keeps_the_action_filter(client, student_headers, admin_headers):
    _submit_many(client, student_headers, 9)
    pages, rows = _walk(
        client,
        f"{API}/admin/audit-events",
        admin_headers,
        {"limit": 4, "action": "job.submitted"},
    )
    assert len(rows) == 9 and {r["action"] for r in rows} == {"job.submitted"}
    link = pages[0].headers["Link"]
    assert "action=job.submitted" in link and "limit=4" in link


@pytest.mark.parametrize(
    "cursor",
    [
        "!!!not-base64!!!",
        _b64(b"{not json"),
        _b64(b"[1, 2]"),
        _b64(json.dumps({"t": "2026-01-05T09:00:00+00:00", "id": "not-a-uuid"}).encode()),
        _b64(json.dumps({"t": "yesterday", "id": uuid.uuid4().hex}).encode()),
        _b64(json.dumps({"t": "2026-01-05T09:00:00", "id": uuid.uuid4().hex}).encode()),  # naive
        _b64(json.dumps({"t": 5, "id": uuid.uuid4().hex}).encode()),
        _b64(json.dumps({"t": "2026-01-05T09:00:00+00:00"}).encode()),
        _b64(json.dumps({"t": "2026-01-05T09:00:00+00:00", "id": "x", "k": "s"}).encode()),
        "A" * 513,
        *(_b64(json.dumps({"t": t, "id": uuid.uuid4().hex}).encode()) for t in EXTREME_TIMESTAMPS),
    ],
)
def test_invalid_cursor_is_422(client, student_headers, admin_headers, cursor):
    for url, headers in (
        (f"{API}/jobs", student_headers),
        (f"{API}/admin/audit-events", admin_headers),
    ):
        response = client.get(url, headers=headers, params={"before": cursor})
        assert response.status_code == 422, (url, response.text)
        assert response.json() == {"detail": "invalid cursor"}


def test_forged_cursor_cannot_reveal_other_users_jobs(client, student_headers, make_user, login):
    mine = _submit_many(client, student_headers, 2)
    make_user("student2", Role.STUDENT)
    theirs = _submit_many(client, login("student2"), 3)
    far_future = encode_cursor(datetime(2099, 1, 1, tzinfo=UTC), uuid.UUID(int=2**128 - 1))
    response = client.get(
        f"{API}/jobs", headers=student_headers, params={"before": far_future, "all": "true"}
    )
    assert response.status_code == 200
    got = {r["id"] for r in response.json()}
    assert got == set(mine) and not got & set(theirs)  # `all` is ignored for students too


def test_last_page_has_no_next_cursor(client, student_headers):
    _submit_many(client, student_headers, 10)
    exact = client.get(f"{API}/jobs", headers=student_headers, params={"limit": 10})
    assert len(exact.json()) == 10  # exactly one full page is not "more rows"
    assert "X-Next-Cursor" not in exact.headers and "Link" not in exact.headers
    short = client.get(f"{API}/jobs", headers=student_headers, params={"limit": 50})
    assert "X-Next-Cursor" not in short.headers and "Link" not in short.headers
    empty = client.get(
        f"{API}/jobs",
        headers=student_headers,
        params={"before": encode_cursor(datetime(2000, 1, 1, tzinfo=UTC), uuid.uuid4())},
    )
    assert empty.json() == [] and "X-Next-Cursor" not in empty.headers


def test_bare_list_body_unchanged(client, student_headers, admin_headers):
    _submit_many(client, student_headers, 3)
    jobs = client.get(f"{API}/jobs", headers=student_headers, params={"limit": 2})
    assert isinstance(jobs.json(), list) and len(jobs.json()) == 2
    plain = client.get(f"{API}/jobs", headers=student_headers)  # no `before`: as before
    assert isinstance(plain.json(), list) and len(plain.json()) == 3
    assert "X-Next-Cursor" not in plain.headers
    audit = client.get(f"{API}/admin/audit-events", headers=admin_headers, params={"limit": 2})
    assert isinstance(audit.json(), list) and len(audit.json()) == 2


# -- the cursor codec itself ----------------------------------------------------------------


def test_cursor_round_trip_uuid_and_string_keys():
    t = datetime(2026, 1, 5, 9, 0, 0, 123456, tzinfo=UTC)
    key = uuid.uuid4()
    token = encode_cursor(t, key)
    assert "=" not in token and "+" not in token and "/" not in token
    assert decode_cursor(token) == (t, key)
    assert json.loads(base64.urlsafe_b64decode(token + "=" * (-len(token) % 4))) == {
        "t": t.isoformat(),
        "id": key.hex,
    }
    named = encode_cursor(t, "node-07")
    assert decode_cursor(named, key="str") == (t, "node-07")
    with pytest.raises(ValueError):
        decode_cursor(named)  # a string-keyed cursor is not a UUID cursor
    with pytest.raises(ValueError):
        decode_cursor(token, key="str")


def test_cursor_normalises_offsets_to_utc_and_rejects_naive():
    plus5 = timezone(timedelta(hours=5))
    key = uuid.uuid4()
    t, _ = decode_cursor(encode_cursor(datetime(2026, 1, 5, 14, 0, tzinfo=plus5), key))
    assert t == datetime(2026, 1, 5, 9, 0, tzinfo=UTC) and t.utcoffset() == timedelta(0)
    with pytest.raises(ValueError):
        encode_cursor(datetime(2026, 1, 5, 9, 0), key)


@pytest.mark.parametrize("value", ["", "A" * 513, "éééé", None, 5])
def test_decode_cursor_rejects_garbage(value):
    with pytest.raises(ValueError):
        decode_cursor(value)


@pytest.mark.parametrize("timestamp", EXTREME_TIMESTAMPS)
@pytest.mark.parametrize("key", ["uuid", "str"])
def test_decode_cursor_out_of_range_timestamp_is_value_error(timestamp, key):
    payload = {"t": timestamp, "id": uuid.uuid4().hex}
    if key == "str":
        payload["k"] = "s"
    with pytest.raises(ValueError, match="invalid cursor"):
        decode_cursor(_b64(json.dumps(payload).encode()), key=key)


def test_keyset_predicate_matches_python_ordering(app):
    """The predicate agrees with (created_at, id) tuple ordering on the real database,
    including rows exactly on the boundary timestamp."""
    from sqlalchemy import select

    from udcs_controller.audit.models import ActorType, AuditEvent

    t0 = datetime(2026, 1, 5, 9, 0, tzinfo=UTC)
    stamps = [t0, t0, t0, t0 + timedelta(microseconds=1), t0 - timedelta(microseconds=1)]
    with app.state.sessionmaker() as db:
        for t in stamps:
            db.add(AuditEvent(created_at=t, actor_type=ActorType.SYSTEM, action="x", details={}))
        db.commit()
        rows = db.scalars(select(AuditEvent)).all()
        for pivot in rows:
            cursor = (pivot.created_at, pivot.id)
            got = db.scalars(
                select(AuditEvent).where(
                    keyset_before(AuditEvent.created_at, AuditEvent.id, cursor)
                )
            ).all()
            want = [r for r in rows if (r.created_at, r.id) < cursor]
            assert {r.id for r in got} == {r.id for r in want}
            # The same instant written with another offset selects the same rows: the
            # boundary is bound through UTCDateTime, never compared as local wall time.
            shifted = (pivot.created_at.astimezone(timezone(timedelta(hours=5))), pivot.id)
            got = db.scalars(
                select(AuditEvent).where(
                    keyset_before(AuditEvent.created_at, AuditEvent.id, shifted)
                )
            ).all()
            assert {r.id for r in got} == {r.id for r in want}


def test_keyset_predicate_matches_python_ordering_for_string_keys(app, make_user):
    """The string-keyed form (pending packages: created_at, digest) agrees too."""
    from sqlalchemy import select

    from udcs_controller.packages.models import Package, PackageKind

    owner = make_user("owner1")
    t0 = datetime(2026, 1, 5, 9, 0, tzinfo=UTC)
    stamps = [t0, t0, t0, t0 + timedelta(microseconds=1), t0 - timedelta(microseconds=1)]
    with app.state.sessionmaker() as db:
        for i, t in enumerate(stamps):
            db.add(
                Package(
                    digest=f"{i:x}" * 64,
                    kind=PackageKind.DATASET,
                    name=f"d{i}",
                    version="1",
                    owner_id=owner.id,
                    manifest={},
                    total_bytes=0,
                    created_at=t,
                )
            )
        db.commit()
        rows = db.scalars(select(Package)).all()
        for pivot in rows:
            cursor = (pivot.created_at, pivot.digest)
            got = db.scalars(
                select(Package).where(keyset_before(Package.created_at, Package.digest, cursor))
            ).all()
            want = [r for r in rows if (r.created_at, r.digest) < cursor]
            assert {r.digest for r in got} == {r.digest for r in want}


def test_migration_0008_round_trip(app):
    """0008 adds jobs.last_report_at and two keyset indexes; 0007 has neither."""

    def shape(connection):
        inspector = sa.inspect(connection)
        return (
            {c["name"] for c in inspector.get_columns("jobs")},
            {i["name"] for i in inspector.get_indexes("jobs")},
            {i["name"] for i in inspector.get_indexes("audit_events")},
        )

    with app.state.engine.begin() as connection:
        cfg = alembic_config()
        cfg.attributes["connection"] = connection
        columns, job_indexes, audit_indexes = shape(connection)
        assert "last_report_at" in columns
        assert "ix_jobs_owner_created_id" in job_indexes
        assert "ix_audit_events_created_id" in audit_indexes

        command.downgrade(cfg, "0007")
        columns, job_indexes, audit_indexes = shape(connection)
        assert "last_report_at" not in columns
        assert "ix_jobs_owner_created_id" not in job_indexes
        assert "ix_audit_events_created_id" not in audit_indexes
        assert "ix_jobs_state_priority_queued_at" in job_indexes  # 0003's index survives

        command.upgrade(cfg, "head")
        columns, job_indexes, audit_indexes = shape(connection)
        assert "last_report_at" in columns
        assert "ix_jobs_owner_created_id" in job_indexes
        assert "ix_audit_events_created_id" in audit_indexes
        context = MigrationContext.configure(connection, opts={"compare_type": True})
        assert compare_metadata(context, Base.metadata) == []  # models equal migrations
