"""Anchor canonical event content and protect it after publication."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

from sentinelflow.serialization import canonical_payload_digest

revision = "0012"
down_revision = "0011"
branch_labels = None
depends_on = None


def upgrade():
    # Resolve deferred FK checks before altering a table updated by this or a prior migration.
    op.execute("SET CONSTRAINTS fk_canonical_event_origin IMMEDIATE")
    op.add_column("canonical_events", sa.Column("canonical_payload_sha256", sa.String(64)))
    op.add_column("canonical_events", sa.Column("canonical_digest_origin", sa.String(16)))

    events = sa.table(
        "canonical_events", sa.column("id", sa.Uuid), sa.column("origin_batch_id", sa.Uuid),
        sa.column("origin_line_number", sa.Integer), sa.column("payload", JSONB),
        sa.column("canonical_payload_sha256", sa.String), sa.column("canonical_digest_origin", sa.String),
    )
    connection = op.get_bind()
    after = None
    read_batch = sa.select(events.c.id, events.c.origin_batch_id, events.c.origin_line_number, events.c.payload).order_by(
        events.c.id
    ).limit(500)
    write_digest = (
        events.update().where(events.c.id == sa.bindparam("event_id"))
        .values(canonical_payload_sha256=sa.bindparam("digest"), canonical_digest_origin="at_migration")
    )
    while True:
        query = read_batch if after is None else read_batch.where(events.c.id > after)
        rows = connection.execute(query).all()
        if not rows:
            break
        connection.execute(write_digest, [
            {"event_id": row.id, "digest": canonical_payload_digest(
                row.id, row.origin_batch_id, row.origin_line_number, row.payload,
            )}
            for row in rows
        ])
        after = rows[-1].id

    op.alter_column("canonical_events", "canonical_payload_sha256", nullable=False)
    op.alter_column("canonical_events", "canonical_digest_origin", nullable=False)
    op.create_check_constraint("ck_canonical_digest_format", "canonical_events", "canonical_payload_sha256 ~ '^[0-9a-f]{64}$'")
    op.create_check_constraint(
        "ck_canonical_digest_origin", "canonical_events", "canonical_digest_origin IN ('at_ingest', 'at_migration')",
    )
    op.execute("""
        CREATE FUNCTION reject_canonical_event_edit() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN RAISE EXCEPTION 'canonical event is immutable'; END
        $$;
        CREATE TRIGGER canonical_event_append_only
            BEFORE UPDATE OR DELETE OR TRUNCATE ON canonical_events
            FOR EACH STATEMENT EXECUTE FUNCTION reject_canonical_event_edit()
    """)
    op.execute("SET CONSTRAINTS fk_canonical_event_origin DEFERRED")


def downgrade():
    raise RuntimeError("Canonical integrity downgrade requires restoring the pre-upgrade backup")
