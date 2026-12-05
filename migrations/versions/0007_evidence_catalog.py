"""Retain evidence manifests, lifecycle state and append-only audit."""

import re
from datetime import UTC, datetime
from types import SimpleNamespace
from uuid import uuid4

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

from sentinelflow.evidence_manifest import manifest_digest, scenario_manifest, source_manifest

revision = "0007"
down_revision = "0006"
branch_labels = None
depends_on = None


def upgrade():
    catalog = op.create_table(
        "evidence_catalog",
        sa.Column("evidence_ref", sa.String(256), primary_key=True),
        sa.Column("batch_id", sa.Uuid()),
        sa.Column("line_number", sa.Integer()),
        sa.Column("event_id", sa.Uuid(), sa.ForeignKey("canonical_events.id")),
        sa.Column("manifest", JSONB, nullable=False),
        sa.Column("manifest_sha256", sa.String(64), nullable=False),
        sa.Column("availability", sa.String(24), nullable=False),
        sa.Column("retention_until", sa.DateTime(timezone=True)),
        sa.Column("hold", sa.Boolean(), nullable=False),
        sa.Column("scenario_bytes", sa.LargeBinary()),
        sa.ForeignKeyConstraint(
            ["batch_id", "line_number"], ["source_import_rows.batch_id", "source_import_rows.line_number"],
            deferrable=True, initially="DEFERRED",
        ),
        sa.CheckConstraint(
            "availability IN ('retained','restricted','purged','legacy_unavailable')", name="ck_evidence_availability",
        ),
        sa.CheckConstraint(
            "(batch_id IS NULL AND line_number IS NULL AND event_id IS NULL) OR "
            "(batch_id IS NOT NULL AND line_number IS NOT NULL AND scenario_bytes IS NULL)",
            name="ck_evidence_storage",
        ),
    )
    for field in ("batch_id", "event_id"):
        op.create_index(f"ix_evidence_catalog_{field}", "evidence_catalog", [field])
    audit = op.create_table(
        "evidence_audit",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("evidence_ref", sa.String(256), sa.ForeignKey("evidence_catalog.evidence_ref"), nullable=False),
        sa.Column("at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("actor", sa.Text(), nullable=False),
        sa.Column("action", sa.String(32), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("result", JSONB, nullable=False),
        sa.Column("request_id", sa.String(128), nullable=False),
    )
    op.create_index("ix_evidence_audit_evidence_ref", "evidence_audit", ["evidence_ref"])
    op.execute("""
        CREATE FUNCTION reject_evidence_audit_edit() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN RAISE EXCEPTION 'evidence audit is append-only'; END
        $$;
        CREATE TRIGGER evidence_audit_append_only BEFORE UPDATE OR DELETE OR TRUNCATE ON evidence_audit
            FOR EACH STATEMENT EXECUTE FUNCTION reject_evidence_audit_edit()
    """)
    op.drop_constraint("ck_source_import_row_outcome", "source_import_rows", type_="check")
    op.create_check_constraint("ck_source_import_row_outcome", "source_import_rows", """
        ((status IN ('accepted','duplicate','conflict')
            AND source_event_id IS NOT NULL AND source_instance_id IS NOT NULL AND source_event_type IS NOT NULL
            AND ((status = 'accepted' AND error_code IS NULL AND reason IS NULL)
              OR (status = 'duplicate' AND canonical_event_id IS NOT NULL AND error_code IS NULL AND reason IS NULL)
              OR (status = 'conflict' AND canonical_event_id IS NOT NULL AND error_code IS NOT NULL AND reason IS NOT NULL)))
         OR (status = 'rejected' AND payload IS NULL AND source_event_id IS NULL AND source_instance_id IS NULL
            AND source_event_type IS NULL AND canonical_event_id IS NULL AND error_code IS NOT NULL AND reason IS NOT NULL))
        AND (raw_bytes IS NULL OR (canonical_event_id IS NOT NULL AND payload IS NOT NULL))
        AND (canonical_event_id IS NULL OR ((raw_bytes IS NULL) = (payload IS NULL)))
    """)
    connection = op.get_bind()
    checked_at = datetime.now(UTC)
    run_id = str(uuid4())
    rows = connection.execute(sa.text("""
        SELECT r.*, b.connector, b.input_name, b.imported_at,
            e.origin_batch_id, e.origin_line_number, e.payload->'raw_event'->>'payload_sha256' AS expected
        FROM source_import_rows r JOIN source_import_batches b ON b.id = r.batch_id
        LEFT JOIN canonical_events e ON e.id = r.canonical_event_id
        WHERE r.status <> 'rejected'
    """)).mappings()
    for part in rows.partitions(500):
        records = []
        checks = []
        for row in part:
            ref = f"{row['origin_batch_id']}:{row['origin_line_number']}" if row["status"] == "conflict" else None
            batch = SimpleNamespace(id=row["batch_id"], connector=row["connector"],
                                    input_name=row["input_name"], imported_at=row["imported_at"])
            expected = row["expected"] if row["status"] == "accepted" else None
            expected = expected.lower() if expected and re.fullmatch("[0-9A-Fa-f]{64}", expected) else None
            raw = row["raw_bytes"]
            manifest, availability = source_manifest(batch, row["line_number"], row, raw,
                                                      conflict_ref=ref, expected=expected, historical=True)
            records.append(dict(evidence_ref=manifest["evidence_ref"], batch_id=batch.id,
                                line_number=row["line_number"], event_id=row["canonical_event_id"],
                                manifest=manifest, manifest_sha256=manifest_digest(manifest),
                                availability=availability, hold=False))
            if manifest["digest_origin"] == "first_observed_at_migration":
                checks.append(dict(id=uuid4(), evidence_ref=manifest["evidence_ref"], at=checked_at,
                                   actor="migration:0007", action="baseline", reason="No independent byte digest",
                                   result={"integrity": "unchecked", "observed_sha256": manifest["byte_sha256"]},
                                   request_id=run_id))
        connection.execute(catalog.insert(), records)
        if checks:
            connection.execute(audit.insert(), checks)
    scenarios = connection.execute(sa.text("""
        SELECT DISTINCT ON (details->'scenario'->>'evidence_ref')
            details->'scenario' AS scenario, scenario_bytes, created_at
        FROM graph_snapshots WHERE details->>'scenario' IS NOT NULL
        ORDER BY details->'scenario'->>'evidence_ref', (scenario_bytes IS NULL), created_at, id
    """)).mappings()
    for row in scenarios:
        scenario = row["scenario"]
        raw = row["scenario_bytes"]
        manifest = scenario_manifest(scenario["evidence_ref"], scenario["input_name"], raw, row["created_at"])
        connection.execute(catalog.insert().values(
            evidence_ref=manifest["evidence_ref"], manifest=manifest, manifest_sha256=manifest_digest(manifest),
            availability="retained" if raw is not None else "legacy_unavailable", hold=False, scenario_bytes=raw,
        ))
    op.execute("UPDATE graph_snapshots SET scenario_bytes = NULL WHERE scenario_bytes IS NOT NULL")


def downgrade():
    raise RuntimeError("Evidence lifecycle downgrade requires restoring the pre-upgrade backup")
