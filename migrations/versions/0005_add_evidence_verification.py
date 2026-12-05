"""Link existing canonical events to source evidence and retain verification runs."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "0005"
down_revision = "0004"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "evidence_verifications",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("batch_id", sa.Uuid(), sa.ForeignKey("source_import_batches.id"), nullable=False),
        sa.Column("checked_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("results", JSONB(), nullable=False),
    )
    op.execute("""
        UPDATE canonical_events
        SET payload = jsonb_set(
            payload,
            '{evidence_refs}',
            (payload->'evidence_refs') || jsonb_build_array(origin_batch_id::text || ':' || origin_line_number)
        )
        WHERE NOT ((payload->'evidence_refs') ? (origin_batch_id::text || ':' || origin_line_number))
    """)


def downgrade() -> None:
    op.execute("""
        UPDATE canonical_events
        SET payload = jsonb_set(
            payload,
            '{evidence_refs}',
            (payload->'evidence_refs') - (origin_batch_id::text || ':' || origin_line_number)
        )
        WHERE (payload->'evidence_refs') ? (origin_batch_id::text || ':' || origin_line_number)
    """)
    op.drop_table("evidence_verifications")
