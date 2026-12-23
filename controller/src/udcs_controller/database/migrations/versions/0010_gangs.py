"""gangs (ADR 0005 section 2, M6b) and the per-owner candidate index

Revision ID: 0010
Revises: 0009
Create Date: 2026-12-01

- `jobs.gang`: true for a gang rank (immutable). The ordinary scheduler skips these
  rows; gang ranks are placed all at once by the gang formation step.
- `jobs.delivered`: false while a claimed gang rank has not yet been reported by its
  node, so the "node no longer has this job" sweep does not requeue it before the node
  has seen it. True for every other row (existing rows included).
- `job_groups.gang_releases`: formation-timeout releases of a gang (capped).
- `nodes.gang_network`: the latest gang-network capability the node advertised.
- `gang_offers`: short-lived offers from nodes that could run a rank of a queued gang.
- `ix_jobs_state_owner_priority`: the scheduler reads queued work per owner (fair share
  with deep array queues), which this index serves in order.

As in 0009, `jobs` is changed with native ALTER statements only (recreate="never"):
rebuilding it on SQLite drops the old table, and with foreign keys on that cascades
into job_logs, job_checkpoints and blob_uploads and silently deletes them.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

from udcs_controller.database.base import UTCDateTime

revision: str = "0010"
down_revision: str | None = "0009"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("jobs", recreate="never") as batch:
        batch.add_column(sa.Column("gang", sa.Boolean(), nullable=False, server_default=sa.false()))
        batch.add_column(
            sa.Column("delivered", sa.Boolean(), nullable=False, server_default=sa.true())
        )
        batch.create_index(
            "ix_jobs_state_owner_priority", ["state", "owner_id", "priority", "queued_at"]
        )
    # Native ALTER only, like `jobs`: these tables are referenced by foreign keys.
    with op.batch_alter_table("job_groups", recreate="never") as batch:
        batch.add_column(
            sa.Column("gang_releases", sa.Integer(), nullable=False, server_default="0")
        )
    with op.batch_alter_table("nodes", recreate="never") as batch:
        batch.add_column(
            sa.Column("gang_network", sa.Boolean(), nullable=False, server_default=sa.false())
        )
    op.create_table(
        "gang_offers",
        sa.Column("group_id", sa.Uuid(), nullable=False),
        sa.Column("node_id", sa.Uuid(), nullable=False),
        sa.Column("offered_at", UTCDateTime(), nullable=False),
        sa.Column("expires_at", UTCDateTime(), nullable=False),
        sa.Column("address", sa.String(length=45), nullable=False),
        sa.Column("gpu_model", sa.String(length=64), nullable=True),
        sa.ForeignKeyConstraint(
            ["group_id"],
            ["job_groups.id"],
            name=op.f("fk_gang_offers_group_id_job_groups"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["node_id"],
            ["nodes.id"],
            name=op.f("fk_gang_offers_node_id_nodes"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("group_id", "node_id", name=op.f("pk_gang_offers")),
    )
    op.create_index(op.f("ix_gang_offers_node_id"), "gang_offers", ["node_id"])


def downgrade() -> None:
    op.drop_index(op.f("ix_gang_offers_node_id"), table_name="gang_offers")
    op.drop_table("gang_offers")
    with op.batch_alter_table("nodes", recreate="never") as batch:
        batch.drop_column("gang_network")
    with op.batch_alter_table("job_groups", recreate="never") as batch:
        batch.drop_column("gang_releases")
    # Index first (SQLite refuses to drop an indexed column); native DROP COLUMN only.
    with op.batch_alter_table("jobs", recreate="never") as batch:
        batch.drop_index("ix_jobs_state_owner_priority")
        batch.drop_column("delivered")
        batch.drop_column("gang")
