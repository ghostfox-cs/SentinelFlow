"""Register LANL authentication sources."""

from alembic import op

revision = "0019"
down_revision = "0018"
branch_labels = None
depends_on = None

HYPOTHESES = "'endpoint_compromise', 'account_compromise', 'benign_routine', 'false_correlation', 'insufficient_visibility'"
PREVIOUS = "'psl', 'wazuh', 'otrf_sysmon', 'network_sensor', 'botsv3'"


def _change(connectors):
    op.drop_constraint("ck_registry_connector", "source_registrations", type_="check")
    op.create_check_constraint("ck_registry_connector", "source_registrations", f"connector IN ({connectors})")


def _change_hypotheses(kinds):
    op.drop_constraint("ck_hypothesis_kind", "hypotheses", type_="check")
    op.create_check_constraint("ck_hypothesis_kind", "hypotheses", f"kind IN ({kinds})")


def upgrade():
    _change(PREVIOUS + ", 'lanl_auth'")
    _change_hypotheses(HYPOTHESES + ", 'identity_network_logon'")


def downgrade():
    _change_hypotheses(HYPOTHESES)
    _change(PREVIOUS)
