"""Record evidence review submissions and independent decisions."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "0018"
down_revision = "0017"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "case_review_submissions",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("run_id", sa.Uuid(), sa.ForeignKey("investigation_runs.id"), nullable=False),
        sa.Column("target", sa.String(160), nullable=False),
        sa.Column("finding", sa.String(24), nullable=False),
        sa.Column("notes", sa.Text(), nullable=False),
        sa.Column("evidence_refs", JSONB(), nullable=False),
        sa.Column("actor", sa.String(64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_case_review_submissions_run_id", "case_review_submissions", ["run_id"])
    op.create_table(
        "case_review_decisions",
        sa.Column("submission_id", sa.Uuid(), sa.ForeignKey("case_review_submissions.id"), primary_key=True),
        sa.Column("outcome", sa.String(24), nullable=False),
        sa.Column("notes", sa.Text(), nullable=False),
        sa.Column("actor", sa.String(64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )


def downgrade():
    op.drop_table("case_review_decisions")
    op.drop_table("case_review_submissions")
