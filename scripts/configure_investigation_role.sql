\set ON_ERROR_STOP on

GRANT USAGE ON SCHEMA public TO :"api_role";
GRANT SELECT ON alembic_version, lab_campaigns, lab_events,
    source_import_batches, source_import_rows, canonical_events,
    graph_snapshots, graph_nodes, graph_edges, graph_edge_evidence, snapshot_timeline,
    evidence_catalog, evidence_audit, evidence_verifications, registered_source_instances,
    investigation_audit, investigation_runs, hypotheses, claims, claim_evidence_links,
    investigation_actions TO :"api_role";
GRANT INSERT ON evidence_audit, investigation_audit TO :"api_role";

GRANT SELECT ON case_review_submissions, case_review_decisions TO :"api_role";
REVOKE INSERT ON case_review_submissions, case_review_decisions FROM :"api_role";

\if :{?review_role}
GRANT USAGE ON SCHEMA public TO :"review_role";
GRANT SELECT ON source_import_batches, source_import_rows, canonical_events,
    graph_snapshots, graph_nodes, graph_edges, graph_edge_evidence, snapshot_timeline,
    evidence_catalog, evidence_verifications, registered_source_instances,
    investigation_runs, hypotheses, claims, claim_evidence_links, investigation_actions TO :"review_role";
GRANT INSERT ON evidence_audit TO :"review_role";
GRANT SELECT, INSERT ON case_review_submissions, case_review_decisions TO :"review_role";
\endif
