"""keyset paging indexes and jobs.last_report_at (web interfaces, W1 G3 and G4)

Revision ID: 0008
Revises: 0007
Create Date: 2026-11-29

`jobs` is never recreated here (recreate="never"). On SQLite a recreate is
CREATE _alembic_tmp_jobs / copy / DROP TABLE jobs / rename, and with PRAGMA
foreign_keys=ON (create_db_engine sets it) the DROP TABLE cascades: every job_logs,
job_checkpoints and blob_uploads row is deleted. Both directions are plain ALTERs:
ADD COLUMN, CREATE/DROP INDEX, and on downgrade a native DROP COLUMN, which SQLite
supports from 3.35.0 and which rewrites rows in place without firing foreign keys.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

from udcs_controller.database.base import UTCDateTime

revision: str = "0008"
down_revision: str | None = "0007"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_SQLITE_DROP_COLUMN = (3, 35, 0)


def _sqlite_version(bind: sa.Connection) -> tuple[int, ...]:
    """The SQLite library the driver links against (pysqlite: the sqlite3 module)."""
    info = getattr(bind.dialect.dbapi, "sqlite_version_info", None)
    if info is None:  # another driver: ask the library itself
        text = bind.exec_driver_sql("SELECT sqlite_version()").scalar_one()
        info = tuple(int(part) for part in str(text).split("."))
    return tuple(info)


def upgrade() -> None:
    with op.batch_alter_table("jobs", recreate="never") as batch:
        batch.add_column(sa.Column("last_report_at", UTCDateTime(), nullable=True))
        batch.create_index("ix_jobs_owner_created_id", ["owner_id", "created_at", "id"])
    op.create_index("ix_audit_events_created_id", "audit_events", ["created_at", "id"])


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "sqlite":
        version = _sqlite_version(bind)
        if version < _SQLITE_DROP_COLUMN:
            raise RuntimeError(
                "downgrading below 0008 on SQLite needs ALTER TABLE ... DROP COLUMN, which "
                f"needs SQLite 3.35.0 or newer; this Python links SQLite "
                f"{'.'.join(map(str, version))}. Nothing was changed. Recreating the jobs "
                "table instead would cascade-delete job_logs, job_checkpoints and "
                "blob_uploads rows, so it is not attempted."
            )
    op.drop_index("ix_audit_events_created_id", table_name="audit_events")
    with op.batch_alter_table("jobs", recreate="never") as batch:
        batch.drop_index("ix_jobs_owner_created_id")
        batch.drop_column("last_report_at")
