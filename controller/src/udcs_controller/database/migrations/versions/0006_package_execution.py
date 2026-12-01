"""package execution: per-node user-code eligibility, package run limits, exit codes

Revision ID: 0006
Revises: 0005
Create Date: 2026-11-27
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

from udcs_controller.database.sqlite_rebuild import (
    rebuild_keeping_referencing_rows,
    require_native_drop_column,
)

revision: str = "0006"
down_revision: str | None = "0005"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

JSON = sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql")


def _add_node_user_code_allowed(recreate: str) -> None:
    with op.batch_alter_table("nodes", recreate=recreate) as batch:
        # Administrator-set; every existing and new node starts NOT eligible for user code.
        batch.add_column(
            sa.Column("user_code_allowed", sa.Boolean(), nullable=False, server_default=sa.false())
        )


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "sqlite":
        # A NOT NULL column with an expression default (sa.false()) forces a rebuild of
        # nodes on SQLite; its DROP TABLE nodes would cascade into hardware_inventories
        # and blob_uploads and null jobs.node_id and job_checkpoints.node_id, which the
        # helper puts back and verifies row by row.
        rebuild_keeping_referencing_rows(
            bind, "nodes", lambda: _add_node_user_code_allowed("always")
        )
    else:
        _add_node_user_code_allowed("auto")
    with op.batch_alter_table("jobs", recreate="auto") as batch:
        batch.add_column(sa.Column("run_limits", JSON, nullable=True))
        batch.add_column(sa.Column("exit_code", sa.Integer(), nullable=True))


def downgrade() -> None:
    # Never a rebuild (recreate="never"): on SQLite, rebuilding nodes or jobs runs DROP
    # TABLE, which with foreign_keys=ON cascades into hardware_inventories, job_logs,
    # job_checkpoints and blob_uploads and nulls jobs.node_id. These columns carry no
    # constraint, so a native DROP COLUMN (SQLite 3.35.0+) removes them in place.
    bind = op.get_bind()
    if bind.dialect.name == "sqlite":
        require_native_drop_column(bind, "downgrading below 0006")
    with op.batch_alter_table("jobs", recreate="never") as batch:
        batch.drop_column("exit_code")
        batch.drop_column("run_limits")
    with op.batch_alter_table("nodes", recreate="never") as batch:
        batch.drop_column("user_code_allowed")
