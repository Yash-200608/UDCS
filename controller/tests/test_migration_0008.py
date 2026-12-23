"""Migration 0008 (W1) keeps every row of `jobs` and of its ON DELETE CASCADE children.

On SQLite a batch migration that *recreates* `jobs` runs DROP TABLE jobs; with
PRAGMA foreign_keys=ON (create_db_engine sets it) that cascades and silently deletes
job_logs, job_checkpoints and blob_uploads rows. 0008 must never recreate the table.
The test runs on whichever backend the test database is (PostgreSQL in CI).
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

import pytest
import sqlalchemy as sa
from alembic import command

from udcs_controller.auth.permissions import Role
from udcs_controller.database.migrate import alembic_config
from udcs_controller.jobs.models import Job, JobCheckpoint, JobLog
from udcs_controller.packages.models import BlobUpload
from udcs_shared.jobs import JobState, WorkloadClass

T0 = datetime(2026, 1, 5, 9, 0, tzinfo=UTC)
CHILD_TABLES = ("job_logs", "job_checkpoints", "blob_uploads")


def _migrate(engine: sa.Engine, revision: str, *, down: bool = False) -> None:
    with engine.begin() as conn:
        cfg = alembic_config()
        cfg.attributes["connection"] = conn
        (command.downgrade if down else command.upgrade)(cfg, revision)


def _counts(engine: sa.Engine, job_id: uuid.UUID) -> dict[str, int]:
    with engine.connect() as conn:
        counts = {
            table: conn.execute(
                sa.text(f"SELECT count(*) FROM {table} WHERE job_id = :j").bindparams(  # noqa: S608
                    sa.bindparam("j", job_id, type_=sa.Uuid())
                )
            ).scalar_one()
            for table in CHILD_TABLES
        }
        counts["jobs"] = conn.execute(
            sa.select(sa.func.count()).select_from(sa.table("jobs", sa.column("id", sa.Uuid())))
        ).scalar_one()
    return counts


def _seed(app, make_user) -> uuid.UUID:
    owner = make_user("owner1", Role.STUDENT)
    job_id = uuid.uuid4()
    with app.state.sessionmaker() as db:
        db.add(
            Job(
                id=job_id,
                owner_id=owner.id,
                name="n",
                kind=WorkloadClass.CPU,
                total_units=10,
                memory_mb=64,
                state=JobState.RUNNING,
                created_at=T0,
                updated_at=T0,
                queued_at=T0,
                attempt=1,
                units_done=3,
                last_report_at=T0,
            )
        )
        db.flush()
        db.add_all(
            [
                JobLog(job_id=job_id, at=T0, attempt=1, source="controller", message="hello"),
                JobLog(job_id=job_id, at=T0, attempt=1, source="agent", message="world"),
                JobCheckpoint(
                    job_id=job_id,
                    version=1,
                    attempt=1,
                    uploader_version=1,
                    units_done=3,
                    sha256="0" * 64,
                    size=1,
                    payload=b"\x00",
                    created_at=T0,
                ),
                BlobUpload(
                    sha256="1" * 64,
                    size=10,
                    state="open",
                    job_id=job_id,
                    attempt=1,
                    created_at=T0,
                    expires_at=T0,
                ),
            ]
        )
        db.commit()
    return job_id


def test_0008_downgrade_and_upgrade_keep_job_children(app, make_user):
    engine = app.state.engine
    job_id = _seed(app, make_user)
    expected = {"job_logs": 2, "job_checkpoints": 1, "blob_uploads": 1, "jobs": 1}
    assert _counts(engine, job_id) == expected

    _migrate(engine, "0007", down=True)
    assert _counts(engine, job_id) == expected, "0008 downgrade must not cascade-delete"
    with engine.connect() as conn:
        assert "last_report_at" not in {c["name"] for c in sa.inspect(conn).get_columns("jobs")}

    _migrate(engine, "head")
    assert _counts(engine, job_id) == expected
    with engine.connect() as conn:
        assert "last_report_at" in {c["name"] for c in sa.inspect(conn).get_columns("jobs")}
        indexes = {i["name"] for i in sa.inspect(conn).get_indexes("jobs")}
    assert "ix_jobs_owner_created_id" in indexes


def test_0008_downgrade_refuses_sqlite_without_drop_column(app, monkeypatch):
    engine = app.state.engine
    if engine.dialect.name != "sqlite":
        pytest.skip("SQLite-only guard")
    # The driver's library version is what runs the ALTER (pysqlite: the sqlite3 module).
    monkeypatch.setattr(engine.dialect.dbapi, "sqlite_version_info", (3, 34, 1))
    monkeypatch.setattr(engine.dialect.dbapi, "sqlite_version", "3.34.1")
    with pytest.raises(RuntimeError, match=r"3\.35"):
        _migrate(engine, "0007", down=True)
    with engine.connect() as conn:  # nothing was changed: the guard runs first
        assert "last_report_at" in {c["name"] for c in sa.inspect(conn).get_columns("jobs")}
        indexes = {i["name"] for i in sa.inspect(conn).get_indexes("audit_events")}
    assert "ix_audit_events_created_id" in indexes
