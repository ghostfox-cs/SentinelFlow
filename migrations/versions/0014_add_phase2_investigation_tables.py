"""Add Phase 2 investigation runs, hypotheses, claims, and append-only action audit tables."""

from alembic import op

revision = "0014"
down_revision = "0013"
branch_labels = None
depends_on = None


def upgrade():
    op.execute("""
        ALTER TABLE source_registrations DROP CONSTRAINT ck_registry_connector;
        ALTER TABLE source_registrations
            ADD CONSTRAINT ck_registry_connector CHECK (connector IN ('psl', 'wazuh', 'otrf_sysmon'));

        CREATE TABLE investigation_runs (
            id uuid PRIMARY KEY,
            snapshot_id uuid NOT NULL REFERENCES graph_snapshots (id),
            case_id text,
            policy_version varchar(32) NOT NULL,
            ruleset_version varchar(32) NOT NULL,
            reasoner_id varchar(64) NOT NULL,
            budget_limit integer NOT NULL,
            budget_used integer NOT NULL,
            status varchar(24) NOT NULL,
            sufficiency jsonb NOT NULL,
            created_at timestamptz NOT NULL,
            CONSTRAINT ck_investigation_run_budget CHECK (budget_limit >= 0 AND budget_used >= 0 AND budget_used <= budget_limit),
            CONSTRAINT ck_investigation_run_status CHECK (status IN ('running', 'completed', 'handed_off', 'aborted'))
        );
        CREATE INDEX ix_investigation_runs_snapshot_id ON investigation_runs(snapshot_id);

        CREATE TABLE hypotheses (
            id uuid PRIMARY KEY,
            run_id uuid NOT NULL REFERENCES investigation_runs (id) ON DELETE CASCADE,
            snapshot_id uuid NOT NULL REFERENCES graph_snapshots (id),
            kind varchar(32) NOT NULL,
            status varchar(24) NOT NULL,
            revision integer NOT NULL,
            summary text NOT NULL,
            details jsonb NOT NULL,
            CONSTRAINT ck_hypothesis_kind CHECK (
                kind IN ('endpoint_compromise', 'account_compromise', 'benign_routine',
                         'false_correlation', 'insufficient_visibility')
            ),
            CONSTRAINT ck_hypothesis_status CHECK (
                status IN ('active', 'supported', 'refuted', 'inconclusive', 'withdrawn')
            ),
            CONSTRAINT ck_hypothesis_revision CHECK (revision >= 1)
        );
        CREATE INDEX ix_hypotheses_run_id ON hypotheses(run_id);

        CREATE TABLE claims (
            id uuid PRIMARY KEY,
            run_id uuid NOT NULL REFERENCES investigation_runs (id) ON DELETE CASCADE,
            snapshot_id uuid NOT NULL REFERENCES graph_snapshots (id),
            hypothesis_id uuid NOT NULL REFERENCES hypotheses (id) ON DELETE CASCADE,
            claim_type varchar(24) NOT NULL,
            basis varchar(24) NOT NULL,
            statement text NOT NULL,
            derivation jsonb,
            CONSTRAINT ck_claim_type CHECK (claim_type IN ('supporting', 'refuting', 'contextual', 'gap_note')),
            CONSTRAINT ck_claim_basis CHECK (basis IN ('direct_observation', 'derived', 'coverage_gap'))
        );
        CREATE INDEX ix_claims_run_id ON claims(run_id);
        CREATE INDEX ix_claims_hypothesis_id ON claims(hypothesis_id);

        CREATE TABLE claim_evidence_links (
            claim_id uuid NOT NULL REFERENCES claims (id) ON DELETE CASCADE,
            evidence_ref varchar(256) NOT NULL,
            PRIMARY KEY (claim_id, evidence_ref)
        );

        CREATE TABLE investigation_actions (
            id uuid PRIMARY KEY,
            run_id uuid NOT NULL REFERENCES investigation_runs (id) ON DELETE CASCADE,
            step_index integer NOT NULL,
            request_id uuid NOT NULL UNIQUE,
            at timestamptz NOT NULL,
            skill_name varchar(64) NOT NULL,
            guardrail_decision varchar(16) NOT NULL,
            reason text NOT NULL,
            details jsonb NOT NULL,
            CONSTRAINT ck_investigation_action_step CHECK (step_index >= 1),
            CONSTRAINT ck_investigation_action_decision CHECK (guardrail_decision IN ('allowed', 'denied', 'skipped'))
        );
        CREATE INDEX ix_investigation_actions_run_id ON investigation_actions(run_id);
        CREATE TRIGGER investigation_actions_append_only
            BEFORE UPDATE OR DELETE OR TRUNCATE ON investigation_actions
            FOR EACH STATEMENT EXECUTE FUNCTION reject_evidence_audit_edit();
    """)


def downgrade():
    raise RuntimeError("Phase 2 downgrade requires restoring the pre-upgrade backup")
