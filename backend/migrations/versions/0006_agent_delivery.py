"""Acknowledged jobs and repeatable results for the lab agent."""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0006"
down_revision = "0005"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("agent_jobs") as table:
        # Jobs that were handed out before this version may be executed without an acknowledgement.
        table.add_column(sa.Column("protocol", sa.Integer(), nullable=False, server_default="1"))
        table.add_column(sa.Column("acknowledged_at", sa.DateTime(timezone=True), nullable=True))
        table.add_column(sa.Column("instance", sa.String(length=64), nullable=True))
        table.add_column(sa.Column("result_digest", sa.String(length=64), nullable=True))
    with op.batch_alter_table("agent_jobs") as table:
        table.alter_column("protocol", existing_type=sa.Integer(), existing_nullable=False, server_default=None)


def downgrade() -> None:
    with op.batch_alter_table("agent_jobs") as table:
        for name in ("result_digest", "instance", "acknowledged_at", "protocol"):
            table.drop_column(name)
