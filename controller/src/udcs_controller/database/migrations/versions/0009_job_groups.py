"""job groups: task arrays (ADR 0005, M6a); gang columns reserved for M6b

Revision ID: 0009
Revises: 0008
Create Date: 2026-11-29

`jobs` gains group_id and task_index. They are added and dropped with native ALTER
statements, never by rebuilding the table on SQLite: SQLite's rebuild drops the old
`jobs`, and with foreign keys on that cascades into job_logs and job_checkpoints and
silently deletes them. SQLite can add a column with an inline REFERENCES clause and can
drop one that is not indexed (drop the indexes first), so neither direction needs a rebuild.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

from udcs_controller.database.base import UTCDateTime

revision: str = "0009"
down_revision: str | None = "0008"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

JSON = sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql")


def _enum(name: str, *values: str) -> sa.Enum:
    return sa.Enum(*values, name=name, native_enum=False, create_constraint=True, length=32)


def upgrade() -> None:
    op.create_table(
        "job_groups",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("owner_id", sa.Uuid(), nullable=False),
        sa.Column("name", sa.String(length=128), nullable=False),
        sa.Column("mode", _enum("group_mode", "array", "gang"), nullable=False),
        sa.Column("task_count", sa.Integer(), nullable=False),
        sa.Column("max_failures", sa.Integer(), nullable=True),
        sa.Column(
            "state",
            _enum("group_state", "queued", "running", "succeeded", "failed", "cancelled"),
            nullable=False,
        ),
        sa.Column("template", JSON, nullable=False),
        sa.Column("priority", sa.Integer(), nullable=False),
        sa.Column("created_at", UTCDateTime(), nullable=False),
        sa.Column("updated_at", UTCDateTime(), nullable=False),
        sa.Column("finished_at", UTCDateTime(), nullable=True),
        sa.Column("gang_attempt", sa.Integer(), nullable=False),
        sa.Column("rendezvous", JSON, nullable=True),
        sa.Column("gang_requeues", sa.Integer(), nullable=False),
        sa.ForeignKeyConstraint(
            ["owner_id"],
            ["users.id"],
            name=op.f("fk_job_groups_owner_id_users"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_job_groups")),
    )
    op.create_index(
        "ix_job_groups_owner_created_id", "job_groups", ["owner_id", "created_at", "id"]
    )

    sqlite = op.get_bind().dialect.name == "sqlite"
    if sqlite:
        # batch mode with recreate="never" cannot add a FOREIGN KEY, and SQLite cannot add
        # one with ALTER TABLE except inline on the new column, so that is what is done.
        uuid_type = sa.Uuid().compile(dialect=op.get_bind().dialect)
        op.execute(
            f"ALTER TABLE jobs ADD COLUMN group_id {uuid_type} "
            "REFERENCES job_groups (id) ON DELETE CASCADE"
        )
    with op.batch_alter_table("jobs", recreate="never") as batch:
        if not sqlite:
            batch.add_column(sa.Column("group_id", sa.Uuid(), nullable=True))
            batch.create_foreign_key(
                op.f("fk_jobs_group_id_job_groups"),
                "job_groups",
                ["group_id"],
                ["id"],
                ondelete="CASCADE",
            )
        batch.add_column(sa.Column("task_index", sa.Integer(), nullable=True))
        batch.create_index(op.f("ix_jobs_group_id"), ["group_id"])
        batch.create_index("uq_jobs_group_task", ["group_id", "task_index"], unique=True)


def downgrade() -> None:
    # Indexes first: SQLite refuses to drop an indexed column. recreate="never": native
    # DROP COLUMN only, never a rebuild of `jobs` (see the module docstring). SQLite 3.35+
    # can drop group_id because its FOREIGN KEY is an inline column constraint.
    with op.batch_alter_table("jobs", recreate="never") as batch:
        batch.drop_index("uq_jobs_group_task")
        batch.drop_index(op.f("ix_jobs_group_id"))
        if op.get_bind().dialect.name != "sqlite":
            batch.drop_constraint(op.f("fk_jobs_group_id_job_groups"), type_="foreignkey")
        batch.drop_column("task_index")
        batch.drop_column("group_id")
    op.drop_index("ix_job_groups_owner_created_id", table_name="job_groups")
    op.drop_table("job_groups")
