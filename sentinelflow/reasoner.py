"""Pluggable reasoning interface, offline replay mock, and Phase 2 investigation runner."""

from __future__ import annotations

from datetime import UTC, datetime
import re
from typing import Protocol
from uuid import UUID, uuid4

from sqlalchemy import select
from sqlalchemy.orm import Session

from sentinelflow.graph import graph_snapshot
from sentinelflow.hypotheses import (
    CitationVerifier,
    evaluate_hypotheses_and_sufficiency,
    ruleset_for_snapshot,
)
from sentinelflow.models import Claim, ClaimEvidenceLink, Hypothesis, InvestigationAction, InvestigationRun
from sentinelflow.policy import (
    LEGACY_REPLAY_POLICY_VERSION,
    POLICY_VERSION,
    SKILL_CATALOG,
    LegacyReplayGuardrails,
    RuleAdaptivePolicy,
    SecurityGuardrails,
    SkillRequest,
    execute_readonly_skill,
    verify_investigation_evidence,
)
from sentinelflow.planner import InvestigationPlanner, build_context, step_request
from sentinelflow.serialization import timestamp
from sentinelflow.snapshots import SnapshotIntegrityError, require_frozen_snapshot, timeline_rows


class InvestigationReasoner(Protocol):
    reasoner_id: str

    def select_next(
        self,
        snapshot: dict,
        executed: set[str],
        observations: dict,
        remaining_budget: int,
    ) -> SkillRequest | None: ...

    def propose_extra_claims(self, snapshot: dict, observations: dict) -> list[dict]: ...


class DeterministicRuleReasoner:
    """Default zero-external-API deterministic rule reasoner."""

    def __init__(self, *, fixed_order: bool = False, use_graph: bool = True) -> None:
        self.reasoner_id = "fixed-rule-v1" if fixed_order else "deterministic-rule-v1"
        self._policy = RuleAdaptivePolicy(fixed_order=fixed_order, use_graph=use_graph)

    def select_next(self, snapshot, executed, observations, remaining_budget):
        return self._policy.select_next(snapshot, executed, observations, remaining_budget)

    def propose_extra_claims(self, snapshot, observations):
        return []


class RecordedMockReasoner:
    """Offline replayable mock reasoner for CI, ablation, and adversarial citation testing."""

    def __init__(
        self,
        *,
        reasoner_id: str = "recorded-mock-v1",
        planned_requests: list[SkillRequest] | None = None,
        proposed_claims: list[dict] | None = None,
    ) -> None:
        self.reasoner_id = reasoner_id
        self._requests = list(planned_requests or [])
        self._claims = list(proposed_claims or [])
        self._cursor = 0

    def select_next(self, snapshot, executed, observations, remaining_budget):
        if self._cursor >= len(self._requests):
            return None
        req = self._requests[self._cursor]
        self._cursor += 1
        return req

    def propose_extra_claims(self, snapshot, observations):
        return list(self._claims)


def run_investigation(
    session: Session,
    snapshot_id: UUID,
    *,
    budget_limit: int = 8,
    reasoner: InvestigationReasoner | None = None,
    planner: InvestigationPlanner | None = None,
    use_graph: bool = True,
    use_competing_hypotheses: bool = True,
    use_sufficiency_gate: bool = True,
    fixed_order: bool = False,
    capture_replay: bool = False,
) -> dict | None:
    """Run a bounded, evidence-grounded Phase 2 investigation over a frozen snapshot."""
    snapshot = graph_snapshot(session, snapshot_id)
    if snapshot is None:
        return None
    require_frozen_snapshot(snapshot)
    timeline = [details for _, details in timeline_rows(session, snapshot_id)]
    observations = verify_investigation_evidence(session, snapshot, timeline)
    if planner is not None and reasoner is not None:
        raise ValueError("Choose either a legacy reasoner or a versioned planner")
    if planner is not None and (not isinstance(planner.planner_id, str)
                                or not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", planner.planner_id)):
        raise ValueError("Planner ID must be a stable, bounded identifier")
    active_reasoner = reasoner or DeterministicRuleReasoner(fixed_order=fixed_order, use_graph=use_graph)
    run_id, created_at = uuid4(), datetime.now(UTC)
    run = evaluate_investigation(
        snapshot, timeline, observations,
        run_id=run_id, created_at=created_at, budget_limit=budget_limit, active_reasoner=active_reasoner,
        use_graph=use_graph, use_competing_hypotheses=use_competing_hypotheses,
        use_sufficiency_gate=use_sufficiency_gate, capture_replay=capture_replay, planner=planner,
    )
    session.add(InvestigationRun(
        id=run_id,
        snapshot_id=snapshot_id,
        case_id=snapshot.get("case_id"),
        policy_version=POLICY_VERSION,
        ruleset_version=run["ruleset_version"],
        reasoner_id=run["reasoner_id"],
        budget_limit=budget_limit,
        budget_used=run["budget_used"],
        status=run["status"],
        sufficiency=run["sufficiency"],
        created_at=created_at,
    ))
    session.flush()

    for hyp in run["hypotheses"]:
        session.add(Hypothesis(
            id=UUID(hyp["hypothesis_id"]),
            run_id=run_id,
            snapshot_id=snapshot_id,
            kind=hyp["kind"],
            status=hyp["status"],
            revision=hyp["revision"],
            summary=hyp["summary"],
            details=hyp,
        ))
    session.flush()

    for claim in run["claims"]:
        claim_uuid = UUID(claim["claim_id"])
        session.add(Claim(
            id=claim_uuid,
            run_id=run_id,
            snapshot_id=snapshot_id,
            hypothesis_id=UUID(claim["hypothesis_id"]),
            claim_type=claim["claim_type"],
            basis=claim["basis"],
            statement=claim["statement"],
            derivation=claim["derivation"],
        ))
        session.flush()
        for ref in claim["evidence_refs"]:
            session.add(ClaimEvidenceLink(claim_id=claim_uuid, evidence_ref=ref))

    for act in run["actions"]:
        session.add(InvestigationAction(
            id=uuid4(),
            run_id=run_id,
            step_index=act["step_index"],
            request_id=UUID(act["request_id"]),
            at=datetime.fromisoformat(act["at"]),
            skill_name=act["skill_name"],
            guardrail_decision=act["guardrail_decision"],
            reason=act["reason"],
            details={key: act[key] for key in (
                "guardrail_reason", "candidates_considered", "skipped", "result", "budget_used",
            )},
        ))
    session.flush()

    return run


def evaluate_investigation(
    snapshot: dict,
    timeline: list[dict],
    evidence: dict,
    *,
    run_id: UUID,
    created_at: datetime,
    budget_limit: int,
    active_reasoner: InvestigationReasoner,
    use_graph: bool,
    use_competing_hypotheses: bool,
    use_sufficiency_gate: bool,
    capture_replay: bool = False,
    legacy_replay: bool = False,
    planner: InvestigationPlanner | None = None,
) -> dict:
    """Execute the same bounded rule investigation online and during offline replay."""
    snapshot_id = UUID(snapshot["snapshot_id"])
    observations = dict(evidence)
    verified_payloads = observations.pop("verified_payloads")
    verified_conflict_pairs = observations.pop("verified_conflict_pairs")
    verifier = CitationVerifier.from_snapshot(snapshot, timeline, observations["evidence_integrity"])
    built_in_policy = planner is None and type(active_reasoner) is DeterministicRuleReasoner
    trusted_trace = built_in_policy or legacy_replay
    if capture_replay and (legacy_replay or not (built_in_policy or planner is not None or type(active_reasoner) is RecordedMockReasoner)):
        raise ValueError("Replay capture requires a built-in rule or recorded mock reasoner")
    guardrail_type = LegacyReplayGuardrails if legacy_replay else SecurityGuardrails
    guardrails = guardrail_type(allowed_snapshot_id=snapshot_id, budget_limit=budget_limit)
    if trusted_trace:
        reasoner_snapshot, reasoner_observations = snapshot, observations
    else:
        reasoner_snapshot = {"snapshot_id": str(snapshot_id)}
        reasoner_observations = {
            "event_count": len(timeline),
            "coverage_gap_count": len(snapshot.get("gaps", [])),
            "verified_evidence_refs": sorted(verifier.verified_refs),
        }

    executed: set[str] = set()
    budget_used = 0
    action_records: list[dict] = []
    step_index = 0
    requests = []

    while True:
        remaining = budget_limit - budget_used
        if planner is None:
            request = active_reasoner.select_next(reasoner_snapshot, executed.copy(), reasoner_observations, remaining)
        else:
            context = build_context(snapshot, timeline, verifier.verified_refs, action_records, remaining)
            choice = planner.plan(context)
            request = None if choice is None else step_request(choice, snapshot_id)
        if request is None:
            break
        if capture_replay and (planner is not None or type(active_reasoner) is RecordedMockReasoner):
            requests.append(guardrails.replay_request(request))
        step_index += 1
        decision, guard_reason = guardrails.check(request, budget_used=budget_used)
        result_summary: dict = {}
        audit_reason = guard_reason
        if decision == "allowed":
            budget_used += SKILL_CATALOG[request.skill_name]["cost"]
            executed.add(request.skill_name)
            result_summary = execute_readonly_skill(request.skill_name, snapshot, timeline, observations)
            audit_reason = request.reason if trusted_trace else "external_reasoner_request"
        action_records.append({
            "step_index": step_index,
            "request_id": str(uuid4()),
            "at": timestamp(datetime.now(UTC)),
            "skill_name": request.skill_name if legacy_replay else guardrails.audit_skill(request.skill_name),
            "guardrail_decision": decision,
            "reason": audit_reason,
            "guardrail_reason": guard_reason,
            "candidates_considered": request.candidates_considered if trusted_trace else [],
            "skipped": request.skipped if trusted_trace else [],
            "result": result_summary,
            "budget_used": budget_used,
        })
        if decision == "denied" and guard_reason == "investigation_budget_exceeded":
            break
        if step_index >= 16:
            break

    extra_claims = active_reasoner.propose_extra_claims(reasoner_snapshot, reasoner_observations) if planner is None else []
    observations.update(observations["security_signals"])
    hypotheses, claims, sufficiency, rejected_claims = evaluate_hypotheses_and_sufficiency(
        run_id=run_id,
        snapshot=snapshot,
        timeline=timeline,
        verifier=verifier,
        observations=observations,
        verified_payloads=verified_payloads,
        verified_conflict_pairs=verified_conflict_pairs,
        extra_claims=extra_claims,
        use_graph=use_graph,
        use_competing_hypotheses=use_competing_hypotheses,
        use_sufficiency_gate=use_sufficiency_gate,
    )

    result = {
        "run_id": str(run_id),
        "snapshot_id": str(snapshot_id),
        "case_id": snapshot.get("case_id"),
        "policy_version": LEGACY_REPLAY_POLICY_VERSION if legacy_replay else POLICY_VERSION,
        "ruleset_version": ruleset_for_snapshot(snapshot),
        "reasoner_id": planner.planner_id if planner is not None else active_reasoner.reasoner_id,
        "budget_limit": budget_limit,
        "budget_used": budget_used,
        "status": "handed_off" if sufficiency["verdict"] == "needs_verification" else "completed",
        "created_at": timestamp(created_at),
        "sufficiency": sufficiency,
        "hypotheses": hypotheses,
        "claims": claims,
        "rejected_claims": rejected_claims,
        "actions": action_records,
    }
    if capture_replay:
        if built_in_policy:
            selector = {
                "kind": "deterministic",
                "fixed_order": active_reasoner._policy.fixed_order,
                "use_graph": active_reasoner._policy.use_graph,
            }
        else:
            selector = {"kind": "recorded_mock", "requests": requests, "claims": extra_claims}
        result["replay_inputs"] = {
            "selector": selector,
            "use_graph": use_graph,
            "use_competing_hypotheses": use_competing_hypotheses,
            "use_sufficiency_gate": use_sufficiency_gate,
            "evidence_integrity": evidence["evidence_integrity"],
            "canonical_failures": evidence["canonical_failures"],
            "verified_payloads": verified_payloads,
            "verified_conflict_pairs": [list(pair) for pair in verified_conflict_pairs],
            "expected_rejected_claims": rejected_claims,
        }
    return result

def latest_investigation(session: Session, snapshot_id: UUID, *, run_id: UUID | None = None) -> dict | None:
    """Return the most recent persisted Phase 2 investigation run for a snapshot."""
    query = select(InvestigationRun).where(InvestigationRun.snapshot_id == snapshot_id)
    if run_id is not None:
        query = query.where(InvestigationRun.id == run_id)
    run = session.scalar(query.order_by(InvestigationRun.created_at.desc(), InvestigationRun.id.desc()).limit(1))
    if run is None:
        return None
    if run.ruleset_version == "1.0.0":
        raise SnapshotIntegrityError("investigation_rerun_required")
    hypotheses = [
        row.details
        for row in session.scalars(
            select(Hypothesis).where(Hypothesis.run_id == run.id).order_by(Hypothesis.kind, Hypothesis.id)
        )
    ]
    claims = []
    for row in session.scalars(select(Claim).where(Claim.run_id == run.id).order_by(Claim.id)):
        refs = list(session.scalars(
            select(ClaimEvidenceLink.evidence_ref)
            .where(ClaimEvidenceLink.claim_id == row.id)
            .order_by(ClaimEvidenceLink.evidence_ref)
        ))
        claims.append({
            "schema_version": "1.0.0",
            "claim_id": str(row.id),
            "run_id": str(row.run_id),
            "snapshot_id": str(row.snapshot_id),
            "hypothesis_id": str(row.hypothesis_id),
            "claim_type": row.claim_type,
            "basis": row.basis,
            "statement": row.statement,
            "evidence_refs": refs,
            "derivation": row.derivation,
        })
    actions = [
        {
            "step_index": act.step_index,
            "request_id": str(act.request_id),
            "at": timestamp(act.at),
            "skill_name": act.skill_name,
            "guardrail_decision": act.guardrail_decision,
            "reason": act.reason,
            **act.details,
        }
        for act in session.scalars(
            select(InvestigationAction)
            .where(InvestigationAction.run_id == run.id)
            .order_by(InvestigationAction.step_index)
        )
    ]
    return {
        "run_id": str(run.id),
        "snapshot_id": str(run.snapshot_id),
        "case_id": run.case_id,
        "policy_version": run.policy_version,
        "ruleset_version": run.ruleset_version,
        "reasoner_id": run.reasoner_id,
        "budget_limit": run.budget_limit,
        "budget_used": run.budget_used,
        "status": run.status,
        "created_at": timestamp(run.created_at),
        "sufficiency": run.sufficiency,
        "hypotheses": hypotheses,
        "claims": claims,
        "actions": actions,
    }
