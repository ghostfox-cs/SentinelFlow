"""Stage validated source events and import outcomes."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "source_import_batches",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("connector", sa.String(16), nullable=False),
        sa.Column("input_name", sa.Text(), nullable=False),
        sa.Column("imported_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_table(
        "source_import_rows",
        sa.Column(
            "batch_id", sa.Uuid(),
            sa.ForeignKey("source_import_batches.id", ondelete="CASCADE"), primary_key=True,
        ),
        sa.Column("line_number", sa.Integer(), primary_key=True),
        sa.Column("status", sa.String(8), nullable=False),
        sa.Column("source_event_id", sa.String(512)),
        sa.Column("source_instance_id", sa.String(256)),
        sa.Column("source_event_type", sa.String(128)),
        sa.Column("error_code", sa.String(40)),
        sa.Column("reason", sa.Text()),
        sa.Column("payload", JSONB(none_as_null=True)),
        sa.CheckConstraint("line_number > 0", name="ck_source_import_positive_line"),
        sa.CheckConstraint(
            "(status = 'accepted' AND payload IS NOT NULL AND source_event_id IS NOT NULL "
            "AND source_instance_id IS NOT NULL AND source_event_type IS NOT NULL "
            "AND error_code IS NULL AND reason IS NULL) OR "
            "(status = 'rejected' AND payload IS NULL AND source_event_id IS NULL "
            "AND source_instance_id IS NULL AND source_event_type IS NULL "
            "AND error_code IS NOT NULL AND reason IS NOT NULL)",
            name="ck_source_import_row_outcome",
        ),
    )


def downgrade() -> None:
    op.drop_table("source_import_rows")
    op.drop_table("source_import_batches")
