"""Catalog rejected inputs and retain bytes for future imports."""

from types import SimpleNamespace

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

from sentinelflow.evidence_manifest import manifest_digest, source_manifest

revision = "0011"
down_revision = "0010"
branch_labels = None
depends_on = None


def upgrade():
    op.drop_constraint("ck_source_import_row_outcome", "source_import_rows", type_="check")
    op.create_check_constraint("ck_source_import_row_outcome", "source_import_rows", """
        ((status IN ('accepted','duplicate','conflict')
            AND source_event_id IS NOT NULL AND source_instance_id IS NOT NULL AND source_event_type IS NOT NULL
            AND ((status = 'accepted' AND error_code IS NULL AND reason IS NULL)
              OR (status = 'duplicate' AND canonical_event_id IS NOT NULL AND error_code IS NULL AND reason IS NULL)
              OR (status = 'conflict' AND canonical_event_id IS NOT NULL AND error_code IS NOT NULL AND reason IS NOT NULL)))
         OR (status = 'rejected' AND payload IS NULL AND source_event_id IS NULL AND source_instance_id IS NULL
            AND source_event_type IS NULL AND canonical_event_id IS NULL AND error_code IS NOT NULL AND reason IS NOT NULL))
        AND (status = 'rejected' OR raw_bytes IS NULL OR (canonical_event_id IS NOT NULL AND payload IS NOT NULL))
        AND (canonical_event_id IS NULL OR ((raw_bytes IS NULL) = (payload IS NULL)))
    """)

    catalog = sa.table(
        "evidence_catalog", sa.column("evidence_ref", sa.String), sa.column("batch_id", sa.Uuid),
        sa.column("line_number", sa.Integer), sa.column("manifest", JSONB),
        sa.column("manifest_sha256", sa.String), sa.column("availability", sa.String),
        sa.column("hold", sa.Boolean),
    )
    connection = op.get_bind()
    rows = connection.execute(sa.text("""
        SELECT r.batch_id, r.line_number, r.status, r.error_code, r.reason,
               b.input_name, b.connector, b.imported_at
        FROM source_import_rows r
        JOIN source_import_batches b ON b.id = r.batch_id
        WHERE r.status = 'rejected'
    """).execution_options(yield_per=500)).mappings()
    for partition in rows.partitions(500):
        entries = []
        for row in partition:
            batch = SimpleNamespace(id=row["batch_id"], input_name=row["input_name"],
                                    connector=row["connector"], imported_at=row["imported_at"])
            manifest, availability = source_manifest(batch, row["line_number"], row, None, historical=True)
            entries.append({
                "evidence_ref": manifest["evidence_ref"], "batch_id": batch.id, "line_number": row["line_number"],
                "manifest": manifest, "manifest_sha256": manifest_digest(manifest),
                "availability": availability, "hold": False,
            })
        connection.execute(catalog.insert(), entries)


def downgrade():
    raise RuntimeError("Rejected evidence downgrade requires restoring the pre-upgrade backup")
