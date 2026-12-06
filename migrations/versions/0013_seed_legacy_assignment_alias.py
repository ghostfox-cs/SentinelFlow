"""Seed the frozen Task 02 synthetic baseline assignment alias in source_aliases."""

from alembic import op
from sqlalchemy.orm import Session

from sentinelflow.source_registry import legacy_instance, seed_assignment_alias

revision = "0013"
down_revision = "0012"
branch_labels = None
depends_on = None


def upgrade():
    with Session(op.get_bind()) as session:
        registration, instance = legacy_instance(
            session, "wazuh", "wazuh-task02", "wazuh-task02", backfill=True,
        )
        seed_assignment_alias(
            session,
            registration,
            instance,
            "src-wazuh-task02",
            actor="migration:0013",
            reason="Frozen Task 02 synthetic baseline compatibility alias migrated out of graph.py",
        )
        session.flush()


def downgrade():
    raise RuntimeError("Registry downgrade requires restoring the pre-upgrade backup")
