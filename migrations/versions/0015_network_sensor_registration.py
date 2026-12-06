"""Allow independent network detectors in the source registry."""

from alembic import op

revision = "0015"
down_revision = "0014"
branch_labels = None
depends_on = None


def upgrade():
    op.drop_constraint("ck_registry_connector", "source_registrations", type_="check")
    op.create_check_constraint(
        "ck_registry_connector", "source_registrations",
        "connector IN ('psl', 'wazuh', 'otrf_sysmon', 'network_sensor')",
    )


def downgrade():
    # The restored constraint rejects a downgrade while network-detector evidence still has registrations.
    op.drop_constraint("ck_registry_connector", "source_registrations", type_="check")
    op.create_check_constraint(
        "ck_registry_connector", "source_registrations",
        "connector IN ('psl', 'wazuh', 'otrf_sysmon')",
    )
