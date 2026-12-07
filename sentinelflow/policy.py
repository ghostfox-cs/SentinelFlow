"""Deterministic read-only skills, rule-based adaptive policy, and security guardrails."""

from __future__ import annotations

from dataclasses import dataclass
from uuid import UUID

from sqlalchemy.orm import Session

from sentinelflow.hypotheses import SUSPICIOUS_PROC_RE, contains_injection_payload
from sentinelflow.evidence import canonical_integrity, inspect_evidence
from sentinelflow.models import CanonicalEvent

POLICY_VERSION = "1.2.0"
LEGACY_REPLAY_POLICY_VERSION = "1.1.0"
UNRECOGNIZED_SKILL = "unrecognized_skill"


@dataclass(frozen=True, slots=True)
class NoSkillParameters:
    """Closed parameter schema for skills that operate on the entire frozen snapshot."""

    @classmethod
    def rejection_reason(cls, value: object) -> str | None:
        if type(value) is cls:
            return None
        if type(value) is not dict:
            return "invalid_skill_params"
        return "unexpected_skill_parameters" if value else None

    @classmethod
    def replay_value(cls, value: object) -> dict | None:
        # Preserve the validation outcome without retaining parameter names or contents.
        reason = cls.rejection_reason(value)
        if reason == "invalid_skill_params":
            return None
        return {"unexpected": True} if reason else {}


SKILL_CATALOG: dict[str, dict] = {
    "check_source_coverage": {
        "parameter_schema": NoSkillParameters,
        "version": "1.0.0",
        "cost": 1,
        "description": "Inspect snapshot source coverage gaps and connector presence.",
    },
    "inspect_timeline": {
        "parameter_schema": NoSkillParameters,
        "version": "1.0.0",
        "cost": 1,
        "description": "Inspect frozen timeline events, PSL access classifications, and process command lines.",
    },
    "expand_entity_neighborhood": {
        "parameter_schema": NoSkillParameters,
        "version": "1.0.0",
        "cost": 1,
        "description": "Inspect graph edges and review collisions around resolved entities.",
    },
    "check_assignment_gaps": {
        "parameter_schema": NoSkillParameters,
        "version": "1.0.0",
        "cost": 1,
        "description": "Inspect scenario assignment linkage and unresolved host/recipient candidates.",
    },
    "inspect_conflicts": {
        "parameter_schema": NoSkillParameters,
        "version": "1.0.0",
        "cost": 2,
        "description": "Query evidence catalog for conflict observations linked to selected batches.",
    },
    "verify_evidence_ref": {
        "parameter_schema": NoSkillParameters,
        "version": "1.0.0",
        "cost": 1,
        "description": "Cross-check snapshot evidence references against live catalog integrity.",
    },
}

SKILL_ALLOWLIST = frozenset(SKILL_CATALOG)


@dataclass(frozen=True)
class SkillRequest:
    skill_name: str
    snapshot_id: UUID | None
    params: NoSkillParameters | dict[str, object] | None
    reason: str
    candidates_considered: list[str]
    skipped: list[dict]


class SecurityGuardrails:
    """Authorize only typed, case-scoped, read-only requests within budget."""

    def __init__(self, allowed_snapshot_id: UUID, budget_limit: int) -> None:
        self.allowed_snapshot_id = allowed_snapshot_id
        self.budget_limit = max(0, budget_limit)

    def check(self, request: SkillRequest, *, budget_used: int) -> tuple[str, str]:
        if type(request.snapshot_id) is not UUID or request.snapshot_id != self.allowed_snapshot_id:
            return "denied", "cross_case_snapshot_access_denied"
        name = self.audit_skill(request.skill_name)
        if name == UNRECOGNIZED_SKILL:
            return "denied", "skill_not_in_allowlist"
        skill = SKILL_CATALOG[name]
        if budget_used + skill["cost"] > self.budget_limit:
            return "denied", "investigation_budget_exceeded"
        reason = skill["parameter_schema"].rejection_reason(request.params)
        return ("denied", reason) if reason else ("allowed", "guardrails_passed")

    @staticmethod
    def audit_skill(skill_name: object) -> str:
        if type(skill_name) is str and skill_name in SKILL_ALLOWLIST:
            return skill_name
        return UNRECOGNIZED_SKILL

    def replay_request(self, request: SkillRequest) -> dict:
        name = self.audit_skill(request.skill_name)
        snapshot_id = request.snapshot_id
        return {
            "skill_name": name,
            "snapshot_id": str(self.allowed_snapshot_id)
            if type(snapshot_id) is UUID and snapshot_id == self.allowed_snapshot_id else None,
            "params": SKILL_CATALOG[name]["parameter_schema"].replay_value(request.params)
            if name != UNRECOGNIZED_SKILL else {},
            "reason": "external_reasoner_request",
            "candidates_considered": [],
            "skipped": [],
        }


class LegacyReplayGuardrails(SecurityGuardrails):
    """Reproduce decisions in existing 1.1.0 bundles during offline replay only."""

    def check(self, request: SkillRequest, *, budget_used: int) -> tuple[str, str]:
        if request.snapshot_id != self.allowed_snapshot_id:
            return "denied", "cross_case_snapshot_access_denied"
        if request.skill_name not in SKILL_ALLOWLIST:
            return "denied", f"skill_not_in_allowlist:{request.skill_name}"
        cost = SKILL_CATALOG[request.skill_name]["cost"]
        if budget_used + cost > self.budget_limit:
            return "denied", "investigation_budget_exceeded"
        if type(request.params) is NoSkillParameters:
            return "allowed", "guardrails_passed"
        if not isinstance(request.params, dict):
            return "denied", "invalid_skill_params"
        for key, value in request.params.items():
            if not isinstance(key, str) or len(key) > 64:
                return "denied", "invalid_param_key"
            if isinstance(value, str) and contains_injection_payload(value):
                return "denied", "untrusted_telemetry_injection_blocked"
        return "allowed", "guardrails_passed"


def investigation_evidence_scope(snapshot: dict, timeline: list[dict]) -> tuple[dict, set[str]]:
    entries = {
        item["evidence_ref"]: item for item in snapshot["input_manifest"]["evidence_index"]
        if (item["disposition"] in {"accepted", "conflict", "scenario"} or item["event_id"])
    }
    refs = (entries.keys() | {item["evidence_ref"] for item in timeline}
            | {item["evidence_ref"] for item in snapshot["evidence"]})
    return entries, refs


def verify_investigation_evidence(session: Session, snapshot: dict, timeline: list[dict]) -> dict:
    """Verify frozen evidence against its manifest and the current source bytes."""
    manifest = snapshot["input_manifest"]
    entries, refs = investigation_evidence_scope(snapshot, timeline)
    outcomes = {}
    conflict_pairs = {}
    for ref in sorted(refs):
        entry = entries.get(ref)
        if not entry or not entry["manifest_sha256"] or not entry["byte_sha256"]:
            outcomes[ref] = "missing_frozen_digest"
            continue
        detail, raw = inspect_evidence(
            session, ref, expected_manifest=entry["manifest_sha256"], expected_bytes=entry["byte_sha256"],
        )
        outcomes[ref] = "verified" if raw is not None else (detail["reason"] if detail else "missing")
        if raw is not None and entry["disposition"] == "conflict":
            original_ref = detail.get("conflicts_with_ref")
            original = entries.get(original_ref) if isinstance(original_ref, str) else None
            if (original and original["disposition"] == "accepted" and original["event_id"]
                    and original["event_id"] == entry["event_id"]
                    and original["byte_sha256"] != entry["byte_sha256"]):
                conflict_pairs[ref] = original_ref

    payloads = {}
    canonical_failures = []
    for item in timeline:
        ref, event_id = item["evidence_ref"], item["event_id"]
        if outcomes[ref] != "verified" or item["evidence_status_at_build"] != "verified":
            continue
        event = session.get(CanonicalEvent, UUID(event_id), populate_existing=True)
        expected = manifest.get("canonical_event_digests", {}).get(event_id)
        if (event is None or expected is None or event.canonical_payload_sha256 != expected
                or canonical_integrity(event)["status"] != "verified"
                or event.payload["raw_event"]["payload_sha256"].lower() != entries[ref]["byte_sha256"]):
            canonical_failures.append(ref)
            outcomes[ref] = "canonical_payload_digest_mismatch"
        else:
            payloads[ref] = event.payload
    return {
        "evidence_integrity": outcomes,
        "canonical_failures": canonical_failures,
        "verified_payloads": payloads,
        "verified_conflict_pairs": tuple(
            (original, conflict) for conflict, original in conflict_pairs.items()
            if original in payloads
        ),
        "security_signals": timeline_signals(payloads),
        "conflict_evidence_refs": sorted(ref for ref, item in entries.items() if item["disposition"] == "conflict"),
    }


def timeline_signals(payloads):
    scanners = []
    suspicious = []
    for ref, payload in payloads.items():
        attrs = payload["attributes"]
        if payload["event_type"] == "email.link_accessed" and attrs.get("access_classification") == "suspected_automated":
            scanners.append(ref)
        if payload["event_type"] == "process.created":
            command = " ".join(str(attrs.get(key, "")) for key in ("process_name", "command_line", "image"))
            if SUSPICIOUS_PROC_RE.search(command):
                suspicious.append(ref)
    return {
        "scanner_evidence_refs": sorted(scanners),
        "suspicious_process_refs": sorted(suspicious),
        "benign_only_endpoint": bool(payloads) and not suspicious and not any(
            item["event_type"].startswith("email.")
            or (item["event_type"] == "network.alert" and item["attributes"]["verdict"] != "benign")
            for item in payloads.values()
        ),
    }


def execute_readonly_skill(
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
        observations.update(observations["security_signals"])
        return {
            "timeline_events": len(timeline),
            "scanner_hits": len(observations["scanner_evidence_refs"]),
            "suspicious_processes": len(observations["suspicious_process_refs"]),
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
        return {"conflict_evidence_count": len(observations["conflict_evidence_refs"])}

    if skill_name == "verify_evidence_ref":
        outcomes = observations["evidence_integrity"]
        return {
            "checked": len(outcomes),
            "verified": sum(status == "verified" for status in outcomes.values()),
            "failed": {ref: status for ref, status in outcomes.items() if status != "verified"},
        }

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
                        params=NoSkillParameters(),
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
                    scored.append((3.0 / cost, name, "record_source_byte_and_manifest_checks"))

        if not scored:
            return None
        scored.sort(key=lambda item: (-item[0], item[1]))
        _, chosen, reason = scored[0]
        return SkillRequest(
            skill_name=chosen,
            snapshot_id=snapshot_id,
            params=NoSkillParameters(),
            reason=reason,
            candidates_considered=[item[1] for item in scored],
            skipped=skipped,
        )
