"""Bind the entire database to one deployment scope on first startup."""

import sqlalchemy as sa
from alembic import op

revision = "0007"
down_revision = "0006"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "workspace_binding",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=False),
        sa.Column("tenant", sa.String(64), nullable=False),
        sa.Column("project", sa.String(64), nullable=False),
        sa.CheckConstraint("id = 1", name="one_workspace"),
    )


def downgrade() -> None:
    op.drop_table("workspace_binding")
