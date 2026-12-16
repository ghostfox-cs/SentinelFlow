from datetime import datetime
from uuid import UUID

from sqlalchemy import (
    CheckConstraint, DateTime, ForeignKey, ForeignKeyConstraint, LargeBinary,
    String, Text, UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    pass


class Campaign(Base):
    __tablename__ = "lab_campaigns"

    id: Mapped[UUID] = mapped_column(primary_key=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    terminal_replay: Mapped[list[dict] | None] = mapped_column(JSONB(none_as_null=True))
    composition: Mapped[dict | None] = mapped_column(JSONB(none_as_null=True))


class LabEvent(Base):
    __tablename__ = "lab_events"

    id: Mapped[UUID] = mapped_column(primary_key=True)
    campaign_id: Mapped[UUID] = mapped_column(ForeignKey("lab_campaigns.id"), index=True)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    payload: Mapped[dict] = mapped_column(JSONB)


class SourceImportBatch(Base):
    __tablename__ = "source_import_batches"

    id: Mapped[UUID] = mapped_column(primary_key=True)
    connector: Mapped[str] = mapped_column(String(16))
    input_name: Mapped[str] = mapped_column(Text)
    imported_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    source_bindings: Mapped[list[dict] | None] = mapped_column(JSONB(none_as_null=True))


class SourceImportRow(Base):
    __tablename__ = "source_import_rows"
    __table_args__ = (
        CheckConstraint("line_number > 0", name="ck_source_import_positive_line"),
        CheckConstraint(
            "((status IN ('accepted', 'duplicate', 'conflict') "
            "AND source_event_id IS NOT NULL AND source_instance_id IS NOT NULL "
            "AND source_event_type IS NOT NULL "
            "AND ((status = 'accepted' AND error_code IS NULL AND reason IS NULL) OR "
            "(status = 'duplicate' AND canonical_event_id IS NOT NULL "
            "AND error_code IS NULL AND reason IS NULL) OR "
            "(status = 'conflict' AND canonical_event_id IS NOT NULL "
            "AND error_code IS NOT NULL AND reason IS NOT NULL))) OR "
            "(status = 'rejected' AND payload IS NULL AND source_event_id IS NULL "
            "AND source_instance_id IS NULL AND source_event_type IS NULL "
            "AND canonical_event_id IS NULL AND error_code IS NOT NULL AND reason IS NOT NULL)) "
            "AND (status = 'rejected' OR raw_bytes IS NULL OR "
            "(canonical_event_id IS NOT NULL AND payload IS NOT NULL)) "
            "AND (canonical_event_id IS NULL OR ((raw_bytes IS NULL) = (payload IS NULL)))",
            name="ck_source_import_row_outcome",
        ),
    )

    batch_id: Mapped[UUID] = mapped_column(
        ForeignKey("source_import_batches.id", ondelete="CASCADE"), primary_key=True
    )
    line_number: Mapped[int] = mapped_column(primary_key=True)
    status: Mapped[str] = mapped_column(String(16))
    source_event_id: Mapped[str | None] = mapped_column(String(512))
    source_instance_id: Mapped[str | None] = mapped_column(String(256))
    source_event_type: Mapped[str | None] = mapped_column(String(128))
    error_code: Mapped[str | None] = mapped_column(String(40))
    reason: Mapped[str | None] = mapped_column(Text)
    payload: Mapped[dict | None] = mapped_column(JSONB(none_as_null=True))

    canonical_event_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("canonical_events.id", name="fk_source_import_canonical_event", use_alter=True)
    )
    raw_bytes: Mapped[bytes | None] = mapped_column(LargeBinary)
    source_identity: Mapped[dict | None] = mapped_column(JSONB(none_as_null=True))


class CanonicalEvent(Base):
    __tablename__ = "canonical_events"
    __table_args__ = (
        ForeignKeyConstraint(
            ["origin_batch_id", "origin_line_number"],
            ["source_import_rows.batch_id", "source_import_rows.line_number"],
            name="fk_canonical_event_origin", deferrable=True, initially="DEFERRED",
        ),
        UniqueConstraint("origin_batch_id", "origin_line_number", name="uq_canonical_event_origin"),
        CheckConstraint("canonical_payload_sha256 ~ '^[0-9a-f]{64}$'", name="ck_canonical_digest_format"),
        CheckConstraint("canonical_digest_origin IN ('at_ingest', 'at_migration')", name="ck_canonical_digest_origin"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True)
    origin_batch_id: Mapped[UUID]
    origin_line_number: Mapped[int]
    source_payload_sha256: Mapped[str] = mapped_column(String(64))
    canonical_payload_sha256: Mapped[str] = mapped_column(String(64))
    canonical_digest_origin: Mapped[str] = mapped_column(String(16))
    payload: Mapped[dict] = mapped_column(JSONB)


class EvidenceVerification(Base):
    __tablename__ = "evidence_verifications"

    id: Mapped[UUID] = mapped_column(primary_key=True)
    batch_id: Mapped[UUID] = mapped_column(ForeignKey("source_import_batches.id"))
    checked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    results: Mapped[dict] = mapped_column(JSONB)


class GraphSnapshot(Base):
    __tablename__ = "graph_snapshots"

    id: Mapped[UUID] = mapped_column(primary_key=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    details: Mapped[dict] = mapped_column(JSONB)
    scenario_bytes: Mapped[bytes | None] = mapped_column(LargeBinary)
    snapshot_sha256: Mapped[str | None] = mapped_column(String(64), unique=True)
    sealed: Mapped[bool] = mapped_column(server_default="false")


class CaseSubmission(Base):
    __tablename__ = "case_submissions"

    id: Mapped[UUID] = mapped_column(primary_key=True)
    module: Mapped[str] = mapped_column(String(32))
    case_name: Mapped[str] = mapped_column(String(120))
    source_id: Mapped[UUID | None]
    snapshot_id: Mapped[UUID] = mapped_column(ForeignKey("graph_snapshots.id"))


class SnapshotTimeline(Base):
    __tablename__ = "snapshot_timeline"
    __table_args__ = (CheckConstraint("position >= 0", name="ck_snapshot_position"),)

    snapshot_id: Mapped[UUID] = mapped_column(
        ForeignKey("graph_snapshots.id", ondelete="CASCADE"), primary_key=True
    )
    position: Mapped[int] = mapped_column(primary_key=True)
    details: Mapped[dict] = mapped_column(JSONB)


class GraphNode(Base):
    __tablename__ = "graph_nodes"

    snapshot_id: Mapped[UUID] = mapped_column(
        ForeignKey("graph_snapshots.id", ondelete="CASCADE"), primary_key=True
    )
    id: Mapped[str] = mapped_column(String(256), primary_key=True)
    details: Mapped[dict] = mapped_column(JSONB)


class GraphEdge(Base):
    __tablename__ = "graph_edges"
    __table_args__ = (
        ForeignKeyConstraint(["snapshot_id", "from_id"], ["graph_nodes.snapshot_id", "graph_nodes.id"]),
        ForeignKeyConstraint(["snapshot_id", "to_id"], ["graph_nodes.snapshot_id", "graph_nodes.id"]),
        CheckConstraint("basis IN ('direct_observation', 'derived')", name="ck_graph_edge_basis"),
    )

    snapshot_id: Mapped[UUID] = mapped_column(
        ForeignKey("graph_snapshots.id", ondelete="CASCADE"), primary_key=True
    )
    id: Mapped[UUID] = mapped_column(primary_key=True)
    from_id: Mapped[str] = mapped_column(String(256))
    to_id: Mapped[str] = mapped_column(String(256))
    relation_type: Mapped[str] = mapped_column(String(48))
    basis: Mapped[str] = mapped_column(String(24))
    details: Mapped[dict] = mapped_column(JSONB)


class GraphEdgeEvidence(Base):
    __tablename__ = "graph_edge_evidence"
    __table_args__ = (
        ForeignKeyConstraint(
            ["snapshot_id", "edge_id"], ["graph_edges.snapshot_id", "graph_edges.id"], ondelete="CASCADE",
        ),
    )

    snapshot_id: Mapped[UUID] = mapped_column(primary_key=True)
    edge_id: Mapped[UUID] = mapped_column(primary_key=True)
    evidence_ref: Mapped[str] = mapped_column(String(256), primary_key=True)
    event_id: Mapped[UUID | None] = mapped_column(ForeignKey("canonical_events.id"))
    details: Mapped[dict] = mapped_column(JSONB)


class EvidenceRecord(Base):
    __tablename__ = "evidence_catalog"
    __table_args__ = (
        ForeignKeyConstraint(
            ["batch_id", "line_number"], ["source_import_rows.batch_id", "source_import_rows.line_number"],
            deferrable=True, initially="DEFERRED",
        ),
        CheckConstraint(
            "availability IN ('retained','restricted','purged','legacy_unavailable')",
            name="ck_evidence_availability",
        ),
        CheckConstraint(
            "(batch_id IS NULL AND line_number IS NULL AND event_id IS NULL) OR "
            "(batch_id IS NOT NULL AND line_number IS NOT NULL AND scenario_bytes IS NULL)",
            name="ck_evidence_storage",
        ),
    )

    evidence_ref: Mapped[str] = mapped_column(String(256), primary_key=True)
    batch_id: Mapped[UUID | None] = mapped_column(index=True)
    line_number: Mapped[int | None]
    event_id: Mapped[UUID | None] = mapped_column(ForeignKey("canonical_events.id"), index=True)
    manifest: Mapped[dict] = mapped_column(JSONB)
    manifest_sha256: Mapped[str] = mapped_column(String(64))
    availability: Mapped[str] = mapped_column(String(24))
    retention_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    hold: Mapped[bool]
    scenario_bytes: Mapped[bytes | None] = mapped_column(LargeBinary)


class EvidenceAudit(Base):
    __tablename__ = "evidence_audit"

    id: Mapped[UUID] = mapped_column(primary_key=True)
    evidence_ref: Mapped[str] = mapped_column(ForeignKey("evidence_catalog.evidence_ref"), index=True)
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    actor: Mapped[str] = mapped_column(Text)
    action: Mapped[str] = mapped_column(String(32))
    reason: Mapped[str] = mapped_column(Text)
    result: Mapped[dict] = mapped_column(JSONB)
    request_id: Mapped[str] = mapped_column(String(128))


class SourceRegistration(Base):
    __tablename__ = "source_registrations"
    __table_args__ = (
        CheckConstraint("connector IN ('psl', 'wazuh', 'otrf_sysmon', 'network_sensor', 'botsv3', 'lanl_auth')", name="ck_registry_connector"),
        CheckConstraint("status IN ('active','paused')", name="ck_registry_status"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True)
    connector: Mapped[str] = mapped_column(String(16))
    scope_id: Mapped[str] = mapped_column(String(128))
    tenant: Mapped[str | None] = mapped_column(String(128))
    status: Mapped[str] = mapped_column(String(16))
    identity_revision: Mapped[int]


class RegisteredSourceInstance(Base):
    __tablename__ = "registered_source_instances"
    __table_args__ = (
        CheckConstraint("status IN ('active','paused','retired')", name="ck_registry_instance_status"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True)
    registration_id: Mapped[UUID] = mapped_column(ForeignKey("source_registrations.id"), index=True)
    producer_id: Mapped[str] = mapped_column(String(256))
    producer_instance: Mapped[str] = mapped_column(String(256))
    legacy_key: Mapped[str | None] = mapped_column(String(1200), unique=True)
    status: Mapped[str] = mapped_column(String(16))
    identity_revision: Mapped[int]


class SourceAlias(Base):
    __tablename__ = "source_aliases"

    connector: Mapped[str] = mapped_column(String(16), primary_key=True)
    scope_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    alias_type: Mapped[str] = mapped_column(String(32), primary_key=True)
    normalized_value: Mapped[str] = mapped_column(String(1200), primary_key=True)
    instance_id: Mapped[UUID] = mapped_column(ForeignKey("registered_source_instances.id"))
    alias_revision: Mapped[int]
    effective_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    approved_by: Mapped[str] = mapped_column(Text)


class SourceRegistryAudit(Base):
    __tablename__ = "source_registry_audit"

    id: Mapped[UUID] = mapped_column(primary_key=True)
    instance_id: Mapped[UUID] = mapped_column(ForeignKey("registered_source_instances.id"), index=True)
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    actor: Mapped[str] = mapped_column(Text)
    action: Mapped[str] = mapped_column(String(32))
    reason: Mapped[str] = mapped_column(Text)
    result: Mapped[dict] = mapped_column(JSONB)


class InvestigationAudit(Base):
    __tablename__ = "investigation_audit"

    request_id: Mapped[UUID] = mapped_column(primary_key=True)
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    actor: Mapped[str] = mapped_column(String(64))
    action: Mapped[str] = mapped_column(String(32))
    snapshot_id: Mapped[UUID | None]
    evidence_ref: Mapped[str | None] = mapped_column(String(256))
    status_code: Mapped[int]
    result: Mapped[str] = mapped_column(String(64))


class InvestigationRun(Base):
    __tablename__ = "investigation_runs"

    id: Mapped[UUID] = mapped_column(primary_key=True)
    snapshot_id: Mapped[UUID] = mapped_column(ForeignKey("graph_snapshots.id"), index=True)
    case_id: Mapped[str | None] = mapped_column(Text)
    policy_version: Mapped[str] = mapped_column(String(32))
    ruleset_version: Mapped[str] = mapped_column(String(32))
    reasoner_id: Mapped[str] = mapped_column(String(64))
    budget_limit: Mapped[int]
    budget_used: Mapped[int]
    status: Mapped[str] = mapped_column(String(24))
    sufficiency: Mapped[dict] = mapped_column(JSONB)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class ReviewSubmission(Base):
    __tablename__ = "case_review_submissions"

    id: Mapped[UUID] = mapped_column(primary_key=True)
    run_id: Mapped[UUID] = mapped_column(ForeignKey("investigation_runs.id"), index=True)
    target: Mapped[str] = mapped_column(String(160))
    finding: Mapped[str] = mapped_column(String(24))
    notes: Mapped[str] = mapped_column(Text)
    evidence_refs: Mapped[list[str]] = mapped_column(JSONB)
    actor: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class ReviewDecision(Base):
    __tablename__ = "case_review_decisions"

    submission_id: Mapped[UUID] = mapped_column(ForeignKey("case_review_submissions.id"), primary_key=True)
    outcome: Mapped[str] = mapped_column(String(24))
    notes: Mapped[str] = mapped_column(Text)
    actor: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class Hypothesis(Base):
    __tablename__ = "hypotheses"

    id: Mapped[UUID] = mapped_column(primary_key=True)
    run_id: Mapped[UUID] = mapped_column(ForeignKey("investigation_runs.id", ondelete="CASCADE"), index=True)
    snapshot_id: Mapped[UUID] = mapped_column(ForeignKey("graph_snapshots.id"))
    kind: Mapped[str] = mapped_column(String(32))
    status: Mapped[str] = mapped_column(String(24))
    revision: Mapped[int]
    summary: Mapped[str] = mapped_column(Text)
    details: Mapped[dict] = mapped_column(JSONB)


class Claim(Base):
    __tablename__ = "claims"

    id: Mapped[UUID] = mapped_column(primary_key=True)
    run_id: Mapped[UUID] = mapped_column(ForeignKey("investigation_runs.id", ondelete="CASCADE"), index=True)
    snapshot_id: Mapped[UUID] = mapped_column(ForeignKey("graph_snapshots.id"))
    hypothesis_id: Mapped[UUID] = mapped_column(ForeignKey("hypotheses.id", ondelete="CASCADE"), index=True)
    claim_type: Mapped[str] = mapped_column(String(24))
    basis: Mapped[str] = mapped_column(String(24))
    statement: Mapped[str] = mapped_column(Text)
    derivation: Mapped[dict | None] = mapped_column(JSONB)


class ClaimEvidenceLink(Base):
    __tablename__ = "claim_evidence_links"

    claim_id: Mapped[UUID] = mapped_column(ForeignKey("claims.id", ondelete="CASCADE"), primary_key=True)
    evidence_ref: Mapped[str] = mapped_column(String(256), primary_key=True)


class InvestigationAction(Base):
    __tablename__ = "investigation_actions"

    id: Mapped[UUID] = mapped_column(primary_key=True)
    run_id: Mapped[UUID] = mapped_column(ForeignKey("investigation_runs.id", ondelete="CASCADE"), index=True)
    step_index: Mapped[int]
    request_id: Mapped[UUID] = mapped_column(unique=True)
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    skill_name: Mapped[str] = mapped_column(String(64))
    guardrail_decision: Mapped[str] = mapped_column(String(16))
    reason: Mapped[str] = mapped_column(Text)
    details: Mapped[dict] = mapped_column(JSONB)
