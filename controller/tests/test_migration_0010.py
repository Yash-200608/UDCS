"""Migration 0010 (gangs) against rows that already exist, in both directions.

As for 0008 and 0009: `jobs` must never be rebuilt on SQLite, because dropping the old
table cascades (foreign keys on) into job_logs, job_checkpoints and blob_uploads and
silently deletes them. Rows are seeded at 0009 and must survive up, down and up again.
Runs on whichever backend the test database is (PostgreSQL in CI).
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

import sqlalchemy as sa
from alembic import command

from udcs_controller.database.base import UTCDateTime
from udcs_controller.database.migrate import alembic_config

T0 = datetime(2026, 1, 5, 9, 0, tzinfo=UTC)
TABLES = ("jobs", "job_logs", "job_checkpoints", "blob_uploads", "job_groups")


def _seed_0009(conn: sa.Connection) -> dict[str, uuid.UUID]:
    owner, job, task, group, node = (uuid.uuid4() for _ in range(5))
    conn.execute(
        sa.table(
            "users",
            sa.column("id", sa.Uuid()),
            sa.column("username", sa.String()),
            sa.column("display_name", sa.String()),
            sa.column("password_hash", sa.String()),
            sa.column("role", sa.String()),
            sa.column("is_active", sa.Boolean()),
            sa.column("created_at", UTCDateTime()),
            sa.column("updated_at", UTCDateTime()),
        )
        .insert()
        .values(
            id=owner,
            username="u",
            display_name="U",
            password_hash="x",
            role="student",
            is_active=True,
            created_at=T0,
            updated_at=T0,
        )
    )
    conn.execute(
        sa.table(
            "job_groups",
            sa.column("id", sa.Uuid()),
            sa.column("owner_id", sa.Uuid()),
            sa.column("name", sa.String()),
            sa.column("mode", sa.String()),
            sa.column("task_count", sa.Integer()),
            sa.column("state", sa.String()),
            sa.column("template", sa.JSON()),
            sa.column("priority", sa.Integer()),
            sa.column("created_at", UTCDateTime()),
            sa.column("updated_at", UTCDateTime()),
            sa.column("gang_attempt", sa.Integer()),
            sa.column("gang_requeues", sa.Integer()),
        )
        .insert()
        .values(
            id=group,
            owner_id=owner,
            name="g",
            mode="array",
            task_count=1,
            state="running",
            template={},
            priority=0,
            created_at=T0,
            updated_at=T0,
            gang_attempt=0,
            gang_requeues=0,
        )
    )
    jobs = sa.table(
        "jobs",
        *(
            sa.column(name, kind)
            for name, kind in (
                ("id", sa.Uuid()),
                ("owner_id", sa.Uuid()),
                ("name", sa.String()),
                ("kind", sa.String()),
                ("total_units", sa.Integer()),
                ("memory_mb", sa.Integer()),
                ("priority", sa.Integer()),
                ("state", sa.String()),
                ("created_at", UTCDateTime()),
                ("updated_at", UTCDateTime()),
                ("queued_at", UTCDateTime()),
                ("attempt", sa.Integer()),
                ("failures", sa.Integer()),
                ("requeues", sa.Integer()),
                ("units_done", sa.Integer()),
                ("cpu_seconds", sa.Float()),
                ("memory_bytes", sa.BigInteger()),
                ("group_id", sa.Uuid()),
                ("task_index", sa.Integer()),
            )
        ),
    )
    common = {
        "owner_id": owner,
        "kind": "cpu",
        "total_units": 10,
        "memory_mb": 256,
        "priority": 0,
        "state": "queued",
        "created_at": T0,
        "updated_at": T0,
        "queued_at": T0,
        "attempt": 0,
        "failures": 0,
        "requeues": 0,
        "units_done": 0,
        "cpu_seconds": 0.0,
        "memory_bytes": 0,
    }
    conn.execute(jobs.insert().values(id=job, name="plain", **common))
    conn.execute(jobs.insert().values(id=task, name="g[0]", group_id=group, task_index=0, **common))
    conn.execute(
        sa.table(
            "job_logs",
            sa.column("job_id", sa.Uuid()),
            sa.column("at", UTCDateTime()),
            sa.column("attempt", sa.Integer()),
            sa.column("source", sa.String()),
            sa.column("message", sa.String()),
        ).insert(),
        [
            {"job_id": j, "at": T0, "attempt": 0, "source": "controller", "message": "m"}
            for j in (job, task)
        ],
    )
    conn.execute(
        sa.table(
            "job_checkpoints",
            sa.column("job_id", sa.Uuid()),
            sa.column("version", sa.Integer()),
            sa.column("attempt", sa.Integer()),
            sa.column("uploader_version", sa.Integer()),
            sa.column("units_done", sa.Integer()),
            sa.column("sha256", sa.String()),
            sa.column("size", sa.Integer()),
            sa.column("payload", sa.LargeBinary()),
            sa.column("created_at", UTCDateTime()),
        )
        .insert()
        .values(
            job_id=task,
            version=1,
            attempt=1,
            uploader_version=1,
            units_done=4,
            sha256="0" * 64,
            size=3,
            payload=b"abc",
            created_at=T0,
        )
    )
    conn.execute(
        sa.table(
            "blob_uploads",
            sa.column("id", sa.Uuid()),
            sa.column("sha256", sa.String()),
            sa.column("size", sa.Integer()),
            sa.column("received", sa.Integer()),
            sa.column("transferred", sa.Integer()),
            sa.column("state", sa.String()),
            sa.column("job_id", sa.Uuid()),
            sa.column("attempt", sa.Integer()),
            sa.column("created_at", UTCDateTime()),
            sa.column("expires_at", UTCDateTime()),
        )
        .insert()
        .values(
            id=uuid.uuid4(),
            sha256="1" * 64,
            size=10,
            received=0,
            transferred=0,
            state="open",
            job_id=task,
            attempt=1,
            created_at=T0,
            expires_at=T0,
        )
    )
    return {"owner": owner, "job": job, "task": task, "group": group, "node": node}


def _counts(conn: sa.Connection) -> tuple[int, ...]:
    return tuple(
        conn.execute(sa.select(sa.func.count()).select_from(sa.table(t))).scalar_one()
        for t in TABLES
    )


def test_0010_round_trip_keeps_jobs_tasks_logs_checkpoints_and_uploads(app, enroll, schema_diffs):
    node_id = uuid.UUID(enroll()[0]["node_id"])  # a real node, for an offer row
    with app.state.engine.begin() as conn:
        cfg = alembic_config()
        cfg.attributes["connection"] = conn
        command.downgrade(cfg, "0009")
        inspector = sa.inspect(conn)
        assert not inspector.has_table("gang_offers")
        assert not {"gang", "delivered"} & {c["name"] for c in inspector.get_columns("jobs")}
        ids = _seed_0009(conn)
        assert _counts(conn) == (2, 2, 1, 1, 1)

        command.upgrade(cfg, "0010")
        assert _counts(conn) == (2, 2, 1, 1, 1)
        rows = conn.execute(sa.text("SELECT gang, delivered FROM jobs")).all()
        # existing rows: not gang ranks, nothing awaiting delivery
        assert [(bool(g), bool(d)) for g, d in rows] == [(False, True), (False, True)]
        conn.execute(
            sa.table(
                "gang_offers",
                sa.column("group_id", sa.Uuid()),
                sa.column("node_id", sa.Uuid()),
                sa.column("offered_at", UTCDateTime()),
                sa.column("expires_at", UTCDateTime()),
                sa.column("address", sa.String()),
            )
            .insert()
            .values(
                group_id=ids["group"],
                node_id=node_id,
                offered_at=T0,
                expires_at=T0,
                address="10.0.0.1",
            )
        )

        command.downgrade(cfg, "0009")
        inspector = sa.inspect(conn)
        assert not inspector.has_table("gang_offers")
        assert not {"gang", "delivered"} & {c["name"] for c in inspector.get_columns("jobs")}
        # The point of the test: nothing was cascaded away, in either direction.
        assert _counts(conn) == (2, 2, 1, 1, 1)
        task = conn.execute(
            sa.text("SELECT group_id, task_index FROM jobs WHERE name = 'g[0]'")
        ).one()
        assert task[1] == 0 and task[0] is not None

        command.upgrade(cfg, "head")
        assert _counts(conn) == (2, 2, 1, 1, 1)
        assert schema_diffs(conn) == []  # the migrations equal the models
