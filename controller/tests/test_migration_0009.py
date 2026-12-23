"""Migration 0009 (job groups) against rows that already exist, in both directions.

The downgrade must not rebuild `jobs` on SQLite: dropping the old table fires
ON DELETE CASCADE into job_logs and job_checkpoints (foreign keys are on), which would
silently delete every log line and checkpoint. This test seeds both and checks they
survive a round trip.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

import sqlalchemy as sa
from alembic import command

from udcs_controller.database.base import UTCDateTime
from udcs_controller.database.migrate import alembic_config

T0 = datetime(2026, 1, 5, 9, 0, tzinfo=UTC)


def _seed_0008(conn: sa.Connection) -> tuple[uuid.UUID, uuid.UUID]:
    owner, job = uuid.uuid4(), uuid.uuid4()
    users = sa.table(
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
    jobs = sa.table(
        "jobs",
        sa.column("id", sa.Uuid()),
        sa.column("owner_id", sa.Uuid()),
        sa.column("name", sa.String()),
        sa.column("kind", sa.String()),
        sa.column("total_units", sa.Integer()),
        sa.column("memory_mb", sa.Integer()),
        sa.column("priority", sa.Integer()),
        sa.column("state", sa.String()),
        sa.column("created_at", UTCDateTime()),
        sa.column("updated_at", UTCDateTime()),
        sa.column("queued_at", UTCDateTime()),
        sa.column("attempt", sa.Integer()),
        sa.column("failures", sa.Integer()),
        sa.column("requeues", sa.Integer()),
        sa.column("units_done", sa.Integer()),
        sa.column("cpu_seconds", sa.Float()),
        sa.column("memory_bytes", sa.BigInteger()),
    )
    logs = sa.table(
        "job_logs",
        sa.column("job_id", sa.Uuid()),
        sa.column("at", UTCDateTime()),
        sa.column("attempt", sa.Integer()),
        sa.column("source", sa.String()),
        sa.column("message", sa.String()),
    )
    checkpoints = sa.table(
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
    conn.execute(
        users.insert().values(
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
        jobs.insert().values(
            id=job,
            owner_id=owner,
            name="old job",
            kind="cpu",
            total_units=10,
            memory_mb=256,
            priority=0,
            state="queued",
            created_at=T0,
            updated_at=T0,
            queued_at=T0,
            attempt=0,
            failures=0,
            requeues=0,
            units_done=0,
            cpu_seconds=0.0,
            memory_bytes=0,
        )
    )
    conn.execute(
        logs.insert(),
        [
            {"job_id": job, "at": T0, "attempt": 0, "source": "controller", "message": "a"},
            {"job_id": job, "at": T0, "attempt": 0, "source": "controller", "message": "b"},
        ],
    )
    conn.execute(
        checkpoints.insert().values(
            job_id=job,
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
    uploads = sa.table(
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
    conn.execute(
        uploads.insert().values(
            id=uuid.uuid4(),
            sha256="1" * 64,
            size=10,
            received=0,
            transferred=0,
            state="open",
            job_id=job,
            attempt=1,
            created_at=T0,
            expires_at=T0,
        )
    )
    return owner, job


def _counts(conn: sa.Connection) -> tuple[int, ...]:
    return tuple(
        conn.execute(sa.select(sa.func.count()).select_from(sa.table(t))).scalar_one()
        for t in ("jobs", "job_logs", "job_checkpoints", "blob_uploads")
    )


def test_0009_round_trip_keeps_existing_jobs_logs_and_checkpoints(app):
    with app.state.engine.begin() as conn:
        cfg = alembic_config()
        cfg.attributes["connection"] = conn
        command.downgrade(cfg, "0008")
        inspector = sa.inspect(conn)
        assert not inspector.has_table("job_groups")
        assert "group_id" not in {c["name"] for c in inspector.get_columns("jobs")}
        owner, job = _seed_0008(conn)
        assert _counts(conn) == (1, 2, 1, 1)

        command.upgrade(cfg, "0009")
        inspector = sa.inspect(conn)
        assert inspector.has_table("job_groups")
        columns = {c["name"] for c in inspector.get_columns("jobs")}
        assert {"group_id", "task_index"} <= columns
        assert _counts(conn) == (1, 2, 1, 1)
        row = conn.execute(sa.text("SELECT group_id, task_index FROM jobs")).one()
        assert tuple(row) == (None, None)

        # Real group data in the new tables, then back down.
        group = uuid.uuid4()
        groups = sa.table(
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
        conn.execute(
            groups.insert().values(
                id=group,
                owner_id=owner,
                name="g",
                mode="array",
                task_count=2,
                state="queued",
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
            sa.column("id", sa.Uuid()),
            sa.column("group_id", sa.Uuid()),
            sa.column("task_index", sa.Integer()),
        )
        conn.execute(jobs.update().where(jobs.c.id == job).values(group_id=group, task_index=0))

        command.downgrade(cfg, "0008")
        inspector = sa.inspect(conn)
        assert not inspector.has_table("job_groups")
        columns = {c["name"] for c in inspector.get_columns("jobs")}
        assert "group_id" not in columns and "task_index" not in columns
        # The point of the test: nothing was cascaded away.
        assert _counts(conn) == (1, 2, 1, 1)

        command.upgrade(cfg, "head")
        assert _counts(conn) == (1, 2, 1, 1)
