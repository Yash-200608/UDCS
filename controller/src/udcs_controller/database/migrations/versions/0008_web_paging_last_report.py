"""keyset paging indexes and jobs.last_report_at (web interfaces, W1 G3 and G4)

Revision ID: 0008
Revises: 0007
Create Date: 2026-11-29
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


def upgrade() -> None:
    with op.batch_alter_table("jobs", recreate="auto") as batch:
        batch.add_column(sa.Column("last_report_at", UTCDateTime(), nullable=True))
        batch.create_index("ix_jobs_owner_created_id", ["owner_id", "created_at", "id"])
    op.create_index("ix_audit_events_created_id", "audit_events", ["created_at", "id"])


def downgrade() -> None:
    op.drop_index("ix_audit_events_created_id", table_name="audit_events")
    with op.batch_alter_table("jobs", recreate="auto") as batch:
        batch.drop_index("ix_jobs_owner_created_id")
        batch.drop_column("last_report_at")
