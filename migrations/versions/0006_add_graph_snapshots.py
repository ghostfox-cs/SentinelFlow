"""Persist case graph snapshots and edge evidence."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "0006"
down_revision = "0005"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "graph_snapshots",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("details", JSONB(), nullable=False),
        sa.Column("scenario_bytes", sa.LargeBinary()),
    )
    op.create_table(
        "graph_nodes",
        sa.Column("snapshot_id", sa.Uuid(), sa.ForeignKey("graph_snapshots.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("id", sa.String(256), primary_key=True),
        sa.Column("details", JSONB(), nullable=False),
    )
    op.create_table(
        "graph_edges",
        sa.Column("snapshot_id", sa.Uuid(), sa.ForeignKey("graph_snapshots.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("from_id", sa.String(256), nullable=False),
        sa.Column("to_id", sa.String(256), nullable=False),
        sa.Column("relation_type", sa.String(48), nullable=False),
        sa.Column("basis", sa.String(24), nullable=False),
        sa.Column("details", JSONB(), nullable=False),
        sa.ForeignKeyConstraint(["snapshot_id", "from_id"], ["graph_nodes.snapshot_id", "graph_nodes.id"]),
        sa.ForeignKeyConstraint(["snapshot_id", "to_id"], ["graph_nodes.snapshot_id", "graph_nodes.id"]),
        sa.CheckConstraint("basis IN ('direct_observation', 'derived')", name="ck_graph_edge_basis"),
    )
    op.create_table(
        "graph_edge_evidence",
        sa.Column("snapshot_id", sa.Uuid(), primary_key=True),
        sa.Column("edge_id", sa.Uuid(), primary_key=True),
        sa.Column("evidence_ref", sa.String(256), primary_key=True),
        sa.Column("event_id", sa.Uuid(), sa.ForeignKey("canonical_events.id")),
        sa.Column("details", JSONB(), nullable=False),
        sa.ForeignKeyConstraint(
            ["snapshot_id", "edge_id"], ["graph_edges.snapshot_id", "graph_edges.id"], ondelete="CASCADE",
        ),
    )


def downgrade() -> None:
    op.drop_table("graph_edge_evidence")
    op.drop_table("graph_edges")
    op.drop_table("graph_nodes")
    op.drop_table("graph_snapshots")
