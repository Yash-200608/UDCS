"""Upgrades 0005, 0006 and 0007 keep every row of the tables they do not drop.

The mirror of test_migration_downgrade_cascades.py: on SQLite a batch migration that
*recreates* `nodes` or `jobs` runs DROP TABLE on the original; with PRAGMA
foreign_keys=ON (create_db_engine sets it) that is an implicit DELETE which fires
ON DELETE CASCADE / SET NULL in every referencing table (hardware_inventories,
job_logs, job_checkpoints, blob_uploads rows vanish; jobs.node_id and
job_checkpoints.node_id are nulled). Each test seeds rows at the lower revision,
upgrades, and compares every pre-existing table row by row on the columns common to
before and after (new columns are allowed). Backend-agnostic: on PostgreSQL no rebuild
happens. (tests/ is not a package, so the small helpers are copied, not imported.)
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

import sqlalchemy as sa
from alembic import command

from udcs_controller.auth.permissions import Role
from udcs_controller.database.base import UTCDateTime
from udcs_controller.database.migrate import alembic_config

T0 = datetime(2026, 1, 5, 9, 0, tzinfo=UTC)


def _migrate(engine: sa.Engine, revision: str, *, down: bool = False) -> None:
    with engine.begin() as conn:
        cfg = alembic_config()
        cfg.attributes["connection"] = conn
        (command.downgrade if down else command.upgrade)(cfg, revision)


def _type(value: Any) -> sa.types.TypeEngine | None:
    if isinstance(value, uuid.UUID):
        return sa.Uuid()
    if isinstance(value, datetime):
        return UTCDateTime()
    if isinstance(value, dict | list):
        return sa.JSON()
    if isinstance(value, bytes):
        return sa.LargeBinary()
    if isinstance(value, bool):
        return sa.Boolean()
    return None


def _insert(conn: sa.Connection, table: str, **values: Any) -> None:
    """Insert the values whose columns exist at the current revision."""
    present = {c["name"] for c in sa.inspect(conn).get_columns(table)}
    values = {k: v for k, v in values.items() if k in present}
    cols = [sa.column(k, _type(v)) for k, v in values.items()]
    conn.execute(sa.insert(sa.table(table, *cols)).values(**values))


def _seed(engine: sa.Engine, owner_id: uuid.UUID) -> None:
    """Rows in every table a nodes/jobs rebuild can reach, with non-null node_id links."""
    node_id, job_id = uuid.uuid4(), uuid.uuid4()
    with engine.begin() as conn:
        _insert(
            conn,
            "nodes",
            id=node_id,
            name="n1",
            hostname="n1",
            admin_state="active",
            credential_hash="c" * 64,
            enrolled_at=T0,
            agent_version="1.0",
            protocol_version=1,
            lab="lab-a",
            credential_issued_at=T0,
            approved_at=T0,
            user_code_allowed=True,  # 0006+
            user_code_image="registry.local/img@sha256:" + "a" * 64,  # 0007
            user_code_audit_id=uuid.uuid4(),
            user_code_granted_at=T0,
            user_code_granted_by_user_id=owner_id,
        )
        _insert(
            conn,
            "hardware_inventories",
            node_id=node_id,
            fingerprint="f" * 64,
            inventory={"cpu": 4},
            logical_cores=4,
            memory_total_bytes=8 << 30,
            gpu_count=0,
            gpu_memory_total_bytes=0,
            updated_at=T0,
        )
        _insert(
            conn,
            "jobs",
            id=job_id,
            owner_id=owner_id,
            name="j1",
            kind="cpu",
            total_units=10,
            memory_mb=64,
            priority=0,
            state="running",
            created_at=T0,
            updated_at=T0,
            queued_at=T0,
            attempt=1,
            failures=0,
            requeues=0,
            node_id=node_id,
            units_done=3,
            cpu_seconds=1.5,
            memory_bytes=1024,
            output_manifest={"files": []},  # 0005+
            run_limits={"wall_seconds": 60},  # 0006+
            exit_code=0,
        )
        for message in ("hello", "world"):
            _insert(
                conn, "job_logs", job_id=job_id, at=T0, attempt=1, source="agent", message=message
            )
        _insert(
            conn,
            "job_checkpoints",
            job_id=job_id,
            version=1,
            attempt=1,
            node_id=node_id,
            uploader_version=1,
            units_done=3,
            sha256="0" * 64,
            size=1,
            payload=b"\x00",
            created_at=T0,
        )
        if sa.inspect(conn).has_table("blob_uploads"):  # 0005+
            _insert(
                conn,
                "blob_uploads",
                id=uuid.uuid4(),
                sha256="1" * 64,
                size=10,
                received=0,
                transferred=0,
                state="open",
                node_id=node_id,
                job_id=job_id,
                attempt=1,
                created_at=T0,
                expires_at=T0,
            )


def _snapshot(engine: sa.Engine) -> dict[str, list[dict[str, Any]]]:
    with engine.connect() as conn:
        names = [t for t in sa.inspect(conn).get_table_names() if t != "alembic_version"]
        return {
            name: [dict(r._mapping) for r in conn.execute(sa.text(f"SELECT * FROM {name}"))]  # noqa: S608
            for name in names
        }


def _columns(engine: sa.Engine, table: str) -> set[str]:
    with engine.connect() as conn:
        return {c["name"] for c in sa.inspect(conn).get_columns(table)}


def _assert_rows_kept(before: dict, after: dict) -> None:
    """Every pre-existing table holds exactly its old rows, on the columns both have."""
    damaged = []
    for table, rows_before in before.items():
        if table not in after:
            continue
        rows_after = after[table]
        if len(rows_after) != len(rows_before):
            damaged.append(f"{table}: {len(rows_before)} rows before, {len(rows_after)} after")
            continue
        if not rows_before:
            continue
        common = set(rows_before[0]) & set(rows_after[0])
        was = sorted(repr(sorted((k, r[k]) for k in common)) for r in rows_before)
        now = sorted(repr(sorted((k, r[k]) for k in common)) for r in rows_after)
        if was != now:
            damaged.append(f"{table}: rows changed")
    assert not damaged, "; ".join(damaged)


def _seeded_at(app, make_user, revision: str) -> dict:
    owner = make_user("owner1", Role.STUDENT)
    engine = app.state.engine
    _migrate(engine, revision, down=True)  # empty of nodes/jobs yet: nothing to lose
    _seed(engine, owner.id)
    before = _snapshot(engine)
    for table in ("nodes", "hardware_inventories", "jobs", "job_logs", "job_checkpoints"):
        assert before[table], f"seed left {table} empty"
    return before


def _assert_fk_clean(engine: sa.Engine) -> None:
    if engine.dialect.name == "sqlite":
        with engine.connect() as conn:
            assert conn.exec_driver_sql("PRAGMA foreign_keys").scalar_one() == 1
            assert conn.exec_driver_sql("PRAGMA foreign_key_check").fetchall() == []


def test_0005_upgrade_keeps_job_children(app, make_user):
    engine = app.state.engine
    before = _seeded_at(app, make_user, "0004")
    _migrate(engine, "0005")
    _assert_rows_kept(before, _snapshot(engine))
    assert {"package_digest", "output_manifest"} <= _columns(engine, "jobs")
    _assert_fk_clean(engine)


def test_0006_upgrade_keeps_node_and_job_children(app, make_user):
    engine = app.state.engine
    before = _seeded_at(app, make_user, "0005")
    _migrate(engine, "0006")
    _assert_rows_kept(before, _snapshot(engine))
    assert "user_code_allowed" in _columns(engine, "nodes")
    assert {"run_limits", "exit_code"} <= _columns(engine, "jobs")
    _assert_fk_clean(engine)


def test_0007_upgrade_keeps_node_children(app, make_user):
    engine = app.state.engine
    before = _seeded_at(app, make_user, "0006")
    _migrate(engine, "0007")
    _assert_rows_kept(before, _snapshot(engine))
    assert {"user_code_image", "user_code_granted_by_user_id"} <= _columns(engine, "nodes")
    _assert_fk_clean(engine)


def test_0004_to_head_in_one_transaction_keeps_rows(app, make_user):
    """The realistic path: one `alembic upgrade head` runs all three steps in a single
    transaction, where PRAGMA foreign_keys cannot be switched off."""
    engine = app.state.engine
    before = _seeded_at(app, make_user, "0004")
    _migrate(engine, "head")
    _assert_rows_kept(before, _snapshot(engine))
    _assert_fk_clean(engine)
