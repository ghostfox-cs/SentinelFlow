"""Persist canonical events and normalized import outcomes."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None

OUTCOME_CONSTRAINT = "ck_source_import_row_outcome"
ORIGINAL_OUTCOME = (
    "(status = 'accepted' AND payload IS NOT NULL AND source_event_id IS NOT NULL "
    "AND source_instance_id IS NOT NULL AND source_event_type IS NOT NULL "
    "AND error_code IS NULL AND reason IS NULL) OR "
    "(status = 'rejected' AND payload IS NULL AND source_event_id IS NULL "
    "AND source_instance_id IS NULL AND source_event_type IS NULL "
    "AND error_code IS NOT NULL AND reason IS NOT NULL)"
)
NORMALIZED_OUTCOME = (
    "((status IN ('accepted', 'duplicate', 'conflict') AND payload IS NOT NULL "
    "AND source_event_id IS NOT NULL AND source_instance_id IS NOT NULL "
    "AND source_event_type IS NOT NULL "
    "AND ((status = 'accepted' AND error_code IS NULL AND reason IS NULL) OR "
    "(status = 'duplicate' AND canonical_event_id IS NOT NULL "
    "AND error_code IS NULL AND reason IS NULL) OR "
    "(status = 'conflict' AND canonical_event_id IS NOT NULL "
    "AND error_code IS NOT NULL AND reason IS NOT NULL))) OR "
    "(status = 'rejected' AND payload IS NULL AND source_event_id IS NULL "
    "AND source_instance_id IS NULL AND source_event_type IS NULL "
    "AND canonical_event_id IS NULL AND error_code IS NOT NULL AND reason IS NOT NULL)) "
    "AND ((canonical_event_id IS NULL) = (raw_bytes IS NULL))"
)


def upgrade() -> None:
    op.create_table(
        "canonical_events",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("origin_batch_id", sa.Uuid(), nullable=False),
        sa.Column("origin_line_number", sa.Integer(), nullable=False),
        sa.Column("source_payload_sha256", sa.String(64), nullable=False),
        sa.Column("payload", JSONB(), nullable=False),
        sa.ForeignKeyConstraint(
            ["origin_batch_id", "origin_line_number"],
            ["source_import_rows.batch_id", "source_import_rows.line_number"],
            name="fk_canonical_event_origin", deferrable=True, initially="DEFERRED",
        ),
        sa.UniqueConstraint("origin_batch_id", "origin_line_number", name="uq_canonical_event_origin"),
    )
    op.add_column("source_import_rows", sa.Column("canonical_event_id", sa.Uuid()))
    op.add_column("source_import_rows", sa.Column("raw_bytes", sa.LargeBinary()))
    op.create_foreign_key(
        "fk_source_import_canonical_event", "source_import_rows", "canonical_events",
        ["canonical_event_id"], ["id"],
    )
    op.drop_constraint(OUTCOME_CONSTRAINT, "source_import_rows", type_="check")
    op.alter_column("source_import_rows", "status", existing_type=sa.String(8), type_=sa.String(16))
    op.create_check_constraint(OUTCOME_CONSTRAINT, "source_import_rows", NORMALIZED_OUTCOME)


def downgrade() -> None:
    op.drop_constraint(OUTCOME_CONSTRAINT, "source_import_rows", type_="check")
    op.execute(
        "UPDATE source_import_rows SET status = 'accepted', error_code = NULL, reason = NULL "
        "WHERE status IN ('duplicate', 'conflict')"
    )
    op.drop_constraint("fk_source_import_canonical_event", "source_import_rows", type_="foreignkey")
    op.drop_column("source_import_rows", "raw_bytes")
    op.drop_column("source_import_rows", "canonical_event_id")
    op.drop_table("canonical_events")
    op.alter_column("source_import_rows", "status", existing_type=sa.String(16), type_=sa.String(8))
    op.create_check_constraint(OUTCOME_CONSTRAINT, "source_import_rows", ORIGINAL_OUTCOME)
