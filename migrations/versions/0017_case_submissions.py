"""Persist local case submission receipts for safe retries."""

import sqlalchemy as sa
from alembic import op

revision = "0017"
down_revision = "0016"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "case_submissions",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("module", sa.String(32), nullable=False),
        sa.Column("case_name", sa.String(120), nullable=False),
        sa.Column("source_id", sa.Uuid()),
        sa.Column("snapshot_id", sa.Uuid(), sa.ForeignKey("graph_snapshots.id"), nullable=False),
    )


def downgrade():
    op.drop_table("case_submissions")
