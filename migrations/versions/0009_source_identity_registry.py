"""Register versioned source identities and historical import bindings."""

from collections import defaultdict
from hashlib import sha256

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Session

from sentinelflow.connectors import SourceIdentity
from sentinelflow.normalization import source_event_uuid
from sentinelflow.serialization import json_line
from sentinelflow.source_registry import legacy_instance, observed_source, registration_record

revision = "0009"
down_revision = "0008"
branch_labels = None
depends_on = None


def upgrade():
    op.execute("""
        CREATE TABLE source_registrations (
            id uuid PRIMARY KEY, connector varchar(16) NOT NULL, scope_id varchar(128) NOT NULL,
            tenant varchar(128), status varchar(16) NOT NULL, identity_revision integer NOT NULL,
            CONSTRAINT ck_registry_connector CHECK (connector IN ('psl','wazuh')),
            CONSTRAINT ck_registry_status CHECK (status IN ('active','paused'))
        );
        CREATE TABLE registered_source_instances (
            id uuid PRIMARY KEY, registration_id uuid NOT NULL REFERENCES source_registrations (id),
            producer_id varchar(256) NOT NULL, producer_instance varchar(256) NOT NULL,
            legacy_key varchar(1200) UNIQUE, status varchar(16) NOT NULL, identity_revision integer NOT NULL,
            CONSTRAINT ck_registry_instance_status CHECK (status IN ('active','paused','retired'))
        );
        CREATE INDEX ix_registered_source_instances_registration_id ON registered_source_instances(registration_id);
        CREATE TABLE source_aliases (
            connector varchar(16) NOT NULL, scope_id varchar(128) NOT NULL, alias_type varchar(32) NOT NULL,
            normalized_value varchar(1200) NOT NULL, instance_id uuid NOT NULL REFERENCES registered_source_instances (id),
            alias_revision integer NOT NULL, effective_at timestamptz NOT NULL, approved_by text NOT NULL,
            PRIMARY KEY (connector, scope_id, alias_type, normalized_value)
        );
        CREATE TABLE source_registry_audit (
            id uuid PRIMARY KEY, instance_id uuid NOT NULL REFERENCES registered_source_instances (id),
            at timestamptz NOT NULL, actor text NOT NULL, action varchar(32) NOT NULL,
            reason text NOT NULL, result jsonb NOT NULL
        );
        CREATE INDEX ix_source_registry_audit_instance_id ON source_registry_audit(instance_id);
        CREATE TRIGGER source_registry_audit_append_only
            BEFORE UPDATE OR DELETE OR TRUNCATE ON source_registry_audit
            FOR EACH STATEMENT EXECUTE FUNCTION reject_evidence_audit_edit();
    """)
    op.add_column("source_import_batches", sa.Column("source_bindings", JSONB(none_as_null=True)))
    op.add_column("source_import_rows", sa.Column("source_identity", JSONB(none_as_null=True)))
    _backfill(op.get_bind())


def _backfill(connection):
    bindings = defaultdict(dict)
    with Session(connection) as session:
        rows = session.execute(sa.text("""
            SELECT r.batch_id, r.line_number, r.canonical_event_id, r.status, r.payload,
                   r.source_event_id, r.source_instance_id, r.source_event_type,
                   b.connector, e.source_payload_sha256
            FROM source_import_rows r JOIN source_import_batches b ON b.id = r.batch_id
            LEFT JOIN canonical_events e ON e.id = r.canonical_event_id
            WHERE r.status <> 'rejected'
            ORDER BY r.batch_id, r.line_number
        """)).mappings()
        for row in rows:
            binding = {"status": "pending", "connector": row["connector"],
                       "reason": "historical_identity_without_verified_observation"}
            key = "pending"
            if row["payload"] is not None and row["canonical_event_id"] is not None:
                native = SourceIdentity(row["source_event_id"], row["source_instance_id"], row["source_event_type"])
                payload, connector = row["payload"], row["connector"]
                try:
                    producer, instance_name = observed_source(connector, native, payload)
                    identity_matches = source_event_uuid(connector, native, payload) == row["canonical_event_id"]
                    source_matches = sha256(json_line(payload)).hexdigest() == row["source_payload_sha256"]
                except (KeyError, TypeError, ValueError, RecursionError):
                    identity_matches = False
                    source_matches = False
                if (identity_matches and len(producer) <= 256 and len(instance_name) <= 256
                        and source_matches == (row["status"] != "conflict")):
                    registration, instance = legacy_instance(session, connector, producer, instance_name, backfill=True)
                    binding = {
                        **registration_record(registration, instance),
                        "matched_by": "legacy_exact",
                        "observed_identity": {"producer_id": producer, "producer_instance": instance_name},
                        "alias_revision": None,
                    }
                    key = str(instance.id)
            bindings[row["batch_id"]][key] = binding
            query = sa.text("""
                UPDATE source_import_rows SET source_identity = :binding
                WHERE batch_id = :batch AND line_number = :line
            """).bindparams(sa.bindparam("binding", type_=JSONB))
            session.execute(query, {"binding": binding, "batch": row["batch_id"], "line": row["line_number"]})
        for batch_id, entries in bindings.items():
            query = sa.text("""
                UPDATE source_import_batches SET source_bindings = :bindings WHERE id = :batch
            """).bindparams(sa.bindparam("bindings", type_=JSONB))
            session.execute(query, {"bindings": [entries[key] for key in sorted(entries)], "batch": batch_id})
        session.flush()


def downgrade():
    raise RuntimeError("Registry downgrade requires restoring the pre-upgrade backup")
