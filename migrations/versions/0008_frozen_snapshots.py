"""Freeze investigation inputs and guard published snapshot components."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "0008"
down_revision = "0007"
branch_labels = None
depends_on = None

COMPONENTS = ("snapshot_timeline", "graph_nodes", "graph_edges", "graph_edge_evidence")


def upgrade():
    op.add_column("graph_snapshots", sa.Column("snapshot_sha256", sa.String(64)))
    op.add_column("graph_snapshots", sa.Column("sealed", sa.Boolean(), nullable=False, server_default="false"))
    op.create_unique_constraint("uq_graph_snapshot_sha256", "graph_snapshots", ["snapshot_sha256"])
    op.create_table(
        "snapshot_timeline",
        sa.Column("snapshot_id", sa.Uuid(), sa.ForeignKey("graph_snapshots.id", ondelete="CASCADE"),
                  primary_key=True),
        sa.Column("position", sa.Integer(), primary_key=True),
        sa.Column("details", JSONB, nullable=False),
        sa.CheckConstraint("position >= 0", name="ck_snapshot_position"),
    )
    op.execute("""
        CREATE FUNCTION guard_published_snapshot() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF OLD.sealed THEN RAISE EXCEPTION 'published investigation snapshot is immutable'; END IF;
            IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
            RETURN NEW;
        END $$;
        CREATE TRIGGER guard_published_snapshot BEFORE UPDATE OR DELETE ON graph_snapshots
            FOR EACH ROW EXECUTE FUNCTION guard_published_snapshot();

        CREATE FUNCTION guard_published_component() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP <> 'INSERT' AND EXISTS (
                SELECT 1 FROM graph_snapshots WHERE id = OLD.snapshot_id AND sealed FOR SHARE
            ) THEN RAISE EXCEPTION 'published investigation component is immutable'; END IF;
            IF TG_OP <> 'DELETE' AND EXISTS (
                SELECT 1 FROM graph_snapshots WHERE id = NEW.snapshot_id AND sealed FOR SHARE
            ) THEN RAISE EXCEPTION 'published investigation component is immutable'; END IF;
            IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
            RETURN NEW;
        END $$;
        CREATE FUNCTION reject_snapshot_truncate() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN RAISE EXCEPTION 'investigation snapshots cannot be truncated'; END $$;
    """)
    for table in COMPONENTS:
        op.execute(f"""
            CREATE TRIGGER guard_published_component BEFORE INSERT OR UPDATE OR DELETE ON {table}
                FOR EACH ROW EXECUTE FUNCTION guard_published_component()
        """)
    for table in (*COMPONENTS, "graph_snapshots"):
        op.execute(f"""
            CREATE TRIGGER reject_snapshot_truncate BEFORE TRUNCATE ON {table}
                FOR EACH STATEMENT EXECUTE FUNCTION reject_snapshot_truncate()
        """)


def downgrade():
    raise RuntimeError("Snapshot downgrade requires restoring the pre-upgrade backup")
