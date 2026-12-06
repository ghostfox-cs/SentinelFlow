"""Deterministic read-only skills, rule-based adaptive policy, and security guardrails."""

from __future__ import annotations

from dataclasses import dataclass
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from sentinelflow.hypotheses import SUSPICIOUS_PROC_RE, contains_injection_payload
from sentinelflow.models import CanonicalEvent, EvidenceRecord

POLICY_VERSION = "1.0.0"

SKILL_CATALOG: dict[str, dict] = {
    "check_source_coverage": {
        "version": "1.0.0",
        "cost": 1,
        "description": "Inspect snapshot source coverage gaps and connector presence.",
    },
    "inspect_timeline": {
        "version": "1.0.0",
        "cost": 1,
        "description": "Inspect frozen timeline events, PSL access classifications, and process command lines.",
    },
    "expand_entity_neighborhood": {
        "version": "1.0.0",
        "cost": 1,
        "description": "Inspect graph edges and review collisions around resolved entities.",
    },
    "check_assignment_gaps": {
        "version": "1.0.0",
        "cost": 1,
        "description": "Inspect scenario assignment linkage and unresolved host/recipient candidates.",
    },
    "inspect_conflicts": {
        "version": "1.0.0",
        "cost": 2,
        "description": "Query evidence catalog for conflict observations linked to selected batches.",
    },
    "verify_evidence_ref": {
        "version": "1.0.0",
        "cost": 1,
        "description": "Cross-check snapshot evidence references against live catalog integrity.",
    },
}

SKILL_ALLOWLIST = frozenset(SKILL_CATALOG)


@dataclass(frozen=True)
class SkillRequest:
    skill_name: str
    snapshot_id: UUID
    params: dict
    reason: str
    candidates_considered: list[str]
    skipped: list[dict]


class SecurityGuardrails:
    """Deterministic enforcement of case boundary, skill allowlist, budget, and parameter safety."""

    def __init__(self, allowed_snapshot_id: UUID, budget_limit: int) -> None:
        self.allowed_snapshot_id = allowed_snapshot_id
        self.budget_limit = max(0, budget_limit)

    def check(self, request: SkillRequest, *, budget_used: int) -> tuple[str, str]:
        if request.snapshot_id != self.allowed_snapshot_id:
            return "denied", "cross_case_snapshot_access_denied"
        if request.skill_name not in SKILL_ALLOWLIST:
            return "denied", f"skill_not_in_allowlist:{request.skill_name}"
        cost = SKILL_CATALOG[request.skill_name]["cost"]
        if budget_used + cost > self.budget_limit:
            return "denied", "investigation_budget_exceeded"
        if not isinstance(request.params, dict):
            return "denied", "invalid_skill_params"
        for key, value in request.params.items():
            if not isinstance(key, str) or len(key) > 64:
                return "denied", "invalid_param_key"
            if isinstance(value, str) and contains_injection_payload(value):
                return "denied", "untrusted_telemetry_injection_blocked"
        return "allowed", "guardrails_passed"


def execute_readonly_skill(
    session: Session,
    skill_name: str,
    snapshot: dict,
    timeline: list[dict],
    observations: dict,
) -> dict:
    """Execute a vetted read-only investigation skill against frozen snapshot & catalog."""
    if skill_name == "check_source_coverage":
        gaps = [g["reason"] for g in snapshot.get("gaps", [])]
        observations["coverage_checked"] = True
        observations["gap_reasons"] = gaps
        return {"gap_count": len(gaps), "gap_reasons": gaps}

    if skill_name == "inspect_timeline":
        scanner_refs = []
        suspicious_proc_refs = []
        proc_count = 0
        for item in timeline:
            event_id = item.get("event_id")
            ev_ref = item.get("evidence_ref")
            if not event_id or not ev_ref:
                continue
            canonical = session.get(CanonicalEvent, UUID(event_id))
            if canonical is None:
                continue
            attrs = canonical.payload.get("attributes", {})
            if canonical.payload.get("event_type") == "email.link_accessed":
                if attrs.get("access_classification") == "suspected_automated":
                    scanner_refs.append(ev_ref)
            if canonical.payload.get("event_type") == "process.created":
                proc_count += 1
                cmd = " ".join(str(attrs.get(k, "")) for k in ("process_name", "command_line", "image"))
                if SUSPICIOUS_PROC_RE.search(cmd):
                    suspicious_proc_refs.append(ev_ref)
        observations["timeline_inspected"] = True
        observations["scanner_evidence_refs"] = sorted(set(scanner_refs))
        observations["suspicious_process_refs"] = sorted(set(suspicious_proc_refs))
        if (proc_count > 0 or len(timeline) > 0) and not suspicious_proc_refs and not any(
            item.get("event_type", "").startswith("email.") for item in timeline
        ):
            observations["benign_only_endpoint"] = True
        return {
            "timeline_events": len(timeline),
            "scanner_hits": len(scanner_refs),
            "suspicious_processes": len(suspicious_proc_refs),
        }

    if skill_name == "expand_entity_neighborhood":
        edge_types = sorted({edge["type"] for edge in snapshot.get("edges", [])})
        review_reasons = sorted({item["reason"] for item in snapshot.get("review", [])})
        observations["graph_expanded"] = True
        observations["edge_types"] = edge_types
        observations["review_reasons"] = review_reasons
        return {"edge_count": len(snapshot.get("edges", [])), "edge_types": edge_types, "review_reasons": review_reasons}

    if skill_name == "check_assignment_gaps":
        assignment_gaps = [g for g in snapshot.get("gaps", []) if "assignment" in g.get("reason", "")]
        observations["assignment_checked"] = True
        return {"assignment_gaps": len(assignment_gaps)}

    if skill_name == "inspect_conflicts":
        batch_ids = [UUID(b) for b in snapshot.get("batch_ids", [])]
        conflict_refs = []
        if batch_ids:
            records = session.scalars(
                select(EvidenceRecord).where(EvidenceRecord.batch_id.in_(batch_ids))
            ).all()
            for rec in records:
                if rec.manifest.get("disposition") == "conflict":
                    conflict_refs.append(rec.evidence_ref)
                    if rec.manifest.get("conflicts_with_ref"):
                        conflict_refs.append(rec.manifest["conflicts_with_ref"])
        observations["conflicts_checked"] = True
        observations["conflict_evidence_refs"] = sorted(set(conflict_refs))
        return {"conflict_evidence_count": len(conflict_refs)}

    if skill_name == "verify_evidence_ref":
        refs = [item["evidence_ref"] for item in snapshot.get("evidence", [])]
        verified_count = 0
        for ref in refs:
            rec = session.get(EvidenceRecord, ref)
            if rec is not None and rec.availability == "retained":
                verified_count += 1
        observations["evidence_verified"] = True
        return {"checked": len(refs), "retained": verified_count}

    raise ValueError(f"Unsupported skill: {skill_name}")


class RuleAdaptivePolicy:
    """Ranks read-only skills by hypothesis-discriminating gain / cost and stops early when decided."""

    def __init__(self, *, fixed_order: bool = False, use_graph: bool = True) -> None:
        self.fixed_order = fixed_order
        self.use_graph = use_graph

    def select_next(
        self,
        snapshot: dict,
        executed: set[str],
        observations: dict,
        remaining_budget: int,
    ) -> SkillRequest | None:
        snapshot_id = UUID(snapshot["snapshot_id"])
        ordered = [
            "check_source_coverage",
            "inspect_timeline",
            "expand_entity_neighborhood",
            "check_assignment_gaps",
            "inspect_conflicts",
            "verify_evidence_ref",
        ]
        if self.fixed_order:
            # Ablation B: fixed order without early stopping or adaptive gain ranking
            for name in ordered:
                if name in executed:
                    continue
                if SKILL_CATALOG[name]["cost"] <= remaining_budget:
                    return SkillRequest(
                        skill_name=name,
                        snapshot_id=snapshot_id,
                        params={},
                        reason="fixed_order_next_skill",
                        candidates_considered=[n for n in ordered if n not in executed],
                        skipped=[],
                    )
            return None

        # Adaptive rule policy: score remaining skills by discriminating gain / cost
        scored: list[tuple[float, str, str]] = []
        skipped: list[dict] = []
        gap_reasons = set(observations.get("gap_reasons", []))
        has_blocking_gap = bool(gap_reasons & {
            "source_evidence_unavailable", "unverified_source_evidence", "scenario_evidence_unavailable",
        })

        for name in ordered:
            if name in executed:
                continue
            cost = SKILL_CATALOG[name]["cost"]
            if cost > remaining_budget:
                skipped.append({"skill": name, "reason": "exceeds_remaining_budget"})
                continue

            if name == "check_source_coverage":
                scored.append((10.0 / cost, name, "establish_visibility_and_blocking_gaps_first"))
            elif name == "inspect_timeline":
                if has_blocking_gap and not snapshot.get("edges"):
                    skipped.append({"skill": name, "reason": "blocking_coverage_gap_already_identified"})
                else:
                    scored.append((8.0 / cost, name, "extract_classification_and_process_indicators"))
            elif name == "expand_entity_neighborhood":
                if not self.use_graph:
                    skipped.append({"skill": name, "reason": "graph_disabled_in_ablation"})
                elif has_blocking_gap:
                    skipped.append({"skill": name, "reason": "early_stop_due_to_blocking_coverage_gap"})
                elif observations.get("scanner_evidence_refs"):
                    skipped.append({"skill": name, "reason": "scanner_refutation_already_established"})
                elif observations.get("benign_only_endpoint"):
                    skipped.append({"skill": name, "reason": "benign_endpoint_baseline_already_established"})
                else:
                    scored.append((6.0 / cost, name, "check_cross_layer_edges_and_entity_collisions"))
            elif name == "check_assignment_gaps":
                if "scenario_assignment_unresolved" in gap_reasons:
                    scored.append((5.0 / cost, name, "inspect_unresolved_host_assignment"))
                else:
                    skipped.append({"skill": name, "reason": "no_assignment_gap_present"})
            elif name == "inspect_conflicts":
                if has_blocking_gap or observations.get("scanner_evidence_refs") or observations.get("benign_only_endpoint"):
                    skipped.append({"skill": name, "reason": "verdict_already_constrained_by_higher_gain_signal"})
                else:
                    scored.append((4.0 / cost, name, "check_source_conflicts_before_confirming_verdict"))
            elif name == "verify_evidence_ref":
                if has_blocking_gap or observations.get("scanner_evidence_refs") or observations.get("benign_only_endpoint"):
                    skipped.append({"skill": name, "reason": "skipped_on_non_supported_early_stop"})
                else:
                    scored.append((3.0 / cost, name, "verify_live_catalog_retention_before_closure"))

        if not scored:
            return None
        scored.sort(key=lambda item: (-item[0], item[1]))
        _, chosen, reason = scored[0]
        return SkillRequest(
            skill_name=chosen,
            snapshot_id=snapshot_id,
            params={},
            reason=reason,
            candidates_considered=[item[1] for item in scored],
            skipped=skipped,
        )
