"""Allow BOTS v3 producers in the source registry."""

from alembic import op

revision = "0016"
down_revision = "0015"
branch_labels = None
depends_on = None


def _replace_constraint(connectors):
    op.drop_constraint("ck_registry_connector", "source_registrations", type_="check")
    op.create_check_constraint("ck_registry_connector", "source_registrations", f"connector IN ({connectors})")


def upgrade():
    _replace_constraint("'psl', 'wazuh', 'otrf_sysmon', 'network_sensor', 'botsv3'")


def downgrade():
    _replace_constraint("'psl', 'wazuh', 'otrf_sysmon', 'network_sensor'")
