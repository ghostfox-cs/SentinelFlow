"""Append-only audit for authenticated investigation access."""

import sqlalchemy as sa
from alembic import op

revision = "0010"
down_revision = "0009"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "investigation_audit",
        sa.Column("request_id", sa.Uuid(), primary_key=True),
        sa.Column("at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("actor", sa.String(64), nullable=False),
        sa.Column("action", sa.String(32), nullable=False),
        sa.Column("snapshot_id", sa.Uuid()),
        sa.Column("evidence_ref", sa.String(256)),
        sa.Column("status_code", sa.Integer(), nullable=False),
        sa.Column("result", sa.String(64), nullable=False),
    )
    op.create_index("ix_investigation_audit_at", "investigation_audit", ["at"])
    op.execute("""
        CREATE TRIGGER investigation_audit_append_only BEFORE UPDATE OR DELETE OR TRUNCATE ON investigation_audit
            FOR EACH STATEMENT EXECUTE FUNCTION reject_evidence_audit_edit()
    """)


def downgrade():
    raise RuntimeError("Investigation audit downgrade requires restoring the pre-upgrade backup")
