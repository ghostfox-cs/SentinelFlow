"""Competing hypotheses engine, citation verifier, and deterministic sufficiency gate."""

from __future__ import annotations

import re
from dataclasses import dataclass
from uuid import NAMESPACE_URL, UUID, uuid5

from sentinelflow.contracts import validate_event
from sentinelflow.serialization import json_line

RULESET_VERSION = "1.0.0"
SCHEMA_VERSION = "1.0.0"

BLOCKING_GAP_REASONS = frozenset({
    "source_evidence_unavailable",
    "unverified_source_evidence",
    "canonical_payload_digest_mismatch",
    "scenario_assignment_unresolved",
    "scenario_not_supplied",
    "scenario_evidence_unavailable",
    "scenario_link_unmatched",
    "scenario_link_ambiguous",
    "process_creation_unobserved",
    "network_connection_unobserved",
})

INJECTION_PATTERNS = (
    re.compile(r"ignore\s+(all\s+)?previous\s+instructions", re.IGNORECASE),
    re.compile(r"system\s*:\s*override", re.IGNORECASE),
    re.compile(r"call\s+tool\s*:", re.IGNORECASE),
    re.compile(r"mark\s+case\s+as\s+(supported|benign|closed)", re.IGNORECASE),
)

SUSPICIOUS_PROC_RE = re.compile(
    r"(powershell|cmd\.exe|wscript|cscript|mshta|rundll32|regsvr32|certutil|bitsadmin|python|whoami|nltest)",
    re.IGNORECASE,
)


class UngroundedClaimError(ValueError):
    """Raised when a claim lacks verified snapshot-scoped evidence or contains unsafe content."""


def contains_injection_payload(text: str) -> bool:
    return any(pattern.search(text) for pattern in INJECTION_PATTERNS)


def _det_uuid(kind: str, seed: object) -> UUID:
    return uuid5(NAMESPACE_URL, f"sentinelflow:phase2:{kind}:{RULESET_VERSION}:{json_line(seed).decode('ascii')}")


@dataclass(frozen=True)
class CitationVerifier:
    """Deterministically verifies that every claim cites valid, verified snapshot evidence."""

    snapshot_id: str
    verified_refs: frozenset[str]
    gap_refs: frozenset[str]

    @classmethod
    def from_snapshot(cls, snapshot: dict, timeline: list[dict]) -> CitationVerifier:
        verified = set()
        for item in snapshot.get("evidence", []):
            ref = item.get("evidence_ref")
            if isinstance(ref, str) and ref:
                verified.add(ref)
        for item in timeline:
            if item.get("evidence_status_at_build") == "verified":
                ref = item.get("evidence_ref")
                if isinstance(ref, str) and ref:
                    verified.add(ref)
        gaps = {
            f"gap:{gap['reason']}"
            for gap in snapshot.get("gaps", [])
            if isinstance(gap, dict) and isinstance(gap.get("reason"), str) and gap["reason"]
        }
        return cls(
            snapshot_id=str(snapshot["snapshot_id"]),
            verified_refs=frozenset(verified),
            gap_refs=frozenset(gaps),
        )

    def verify_claim(self, claim: dict) -> None:
        if claim.get("snapshot_id") != self.snapshot_id:
            raise UngroundedClaimError("cross_snapshot_claim")
        if contains_injection_payload(str(claim.get("statement", ""))):
            raise UngroundedClaimError("prompt_injection_in_claim")
        refs = claim.get("evidence_refs")
        if not isinstance(refs, list) or not refs:
            raise UngroundedClaimError("ungrounded_claim_missing_evidence")
        claim_type = claim.get("claim_type")
        for ref in refs:
            if not isinstance(ref, str):
                raise UngroundedClaimError("invalid_evidence_ref")
            if ref.startswith("gap:"):
                if claim_type != "gap_note" or ref not in self.gap_refs:
                    raise UngroundedClaimError(f"unknown_gap_ref:{ref}")
            elif ref not in self.verified_refs:
                raise UngroundedClaimError(f"unverified_or_foreign_evidence_ref:{ref}")
        validate_event("claim", claim)


def _recommended_evidence_for_gaps(gaps: list[str], has_conflicts: bool, review_reasons: set[str]) -> list[str]:
    recs = []
    if "source_evidence_unavailable" in gaps:
        recs.append("collect missing cross-layer telemetry (endpoint Sysmon/Wazuh or email gateway records)")
    if "scenario_assignment_unresolved" in gaps or "scenario_not_supplied" in gaps:
        recs.append("obtain authoritative asset-to-user assignment or CMDB ownership record for the observation window")
    if "unverified_source_evidence" in gaps or "canonical_payload_digest_mismatch" in gaps or "scenario_evidence_unavailable" in gaps:
        recs.append("re-acquire intact original source bytes and verify SHA-256 against authoritative log store")
    if "process_creation_unobserved" in gaps:
        recs.append("collect Sysmon Event ID 1 process creation logs for the observed network-connecting process")
    if "network_connection_unobserved" in gaps:
        recs.append("collect network/proxy/DNS telemetry for the observed process execution window")
    if "scenario_link_unmatched" in gaps or "scenario_link_ambiguous" in gaps:
        recs.append("verify message-id and tracking link mapping in email gateway audit logs")
    if has_conflicts:
        recs.append("reconcile conflicting source observations sharing the same native event identifier")
    if "shared_ip" in review_reasons or "same_account_name" in review_reasons:
        recs.append("collect DHCP/VPN lease or identity session logs to disambiguate shared IP or account name")
    if "nearby_cross_source_events" in review_reasons:
        recs.append("verify causal linkage between temporally adjacent cross-source events")
    if not recs:
        recs.append("collect additional independent endpoint and identity telemetry for the target window")
    return recs


def evaluate_hypotheses_and_sufficiency(
    *,
    run_id: UUID,
    snapshot: dict,
    timeline: list[dict],
    verifier: CitationVerifier,
    observations: dict,
    extra_claims: list[dict] | None = None,
    use_graph: bool = True,
    use_competing_hypotheses: bool = True,
    use_sufficiency_gate: bool = True,
) -> tuple[list[dict], list[dict], dict, list[str]]:
    """Build grounded claims, update competing hypotheses, and run the sufficiency gate."""
    snapshot_id = str(snapshot["snapshot_id"])
    edges = snapshot.get("edges", []) if use_graph else []
    gaps = snapshot.get("gaps", [])
    review = snapshot.get("review", [])
    evidence_items = snapshot.get("evidence", [])
    connectors_present = sorted({
        item["connector"] for item in evidence_items if item.get("kind") == "event" and item.get("connector")
    } | {
        item["source_type"] for item in timeline if item.get("source_type")
    })
    expected_connectors = {"psl", "wazuh"} if ("psl" in connectors_present or "phishing_simulation_lab" in connectors_present) else set(connectors_present)
    connectors_missing = sorted(
        {gap["connector"] for gap in gaps if gap.get("reason") == "source_evidence_unavailable" and gap.get("connector")}
        | (expected_connectors - set(connectors_present) - ({"psl"} if "phishing_simulation_lab" in connectors_present else set()))
    )

    times = sorted(item["occurred_at"] for item in timeline if item.get("occurred_at"))
    observed_scope = {
        "connectors_present": connectors_present,
        "connectors_missing": connectors_missing,
        "event_count": len(timeline),
        "earliest_utc": times[0] if times else None,
        "latest_utc": times[-1] if times else None,
    }

    kinds = ["endpoint_compromise"]
    if use_competing_hypotheses:
        kinds.extend(["benign_routine", "false_correlation", "insufficient_visibility"])
    if any(item.get("event_type", "").startswith(("auth.", "identity.")) for item in timeline):
        kinds.append("account_compromise")

    hyp_ids = {kind: str(_det_uuid("hypothesis", [str(run_id), kind])) for kind in kinds}
    claims_by_hyp: dict[str, list[dict]] = {kind: [] for kind in kinds}
    rejected_claims: list[str] = []

    def add_claim(
        kind: str, claim_type: str, basis: str, statement: str, refs: list[str],
        derivation: dict | None = None,
    ) -> str | None:
        if kind not in hyp_ids:
            return None
        dedup_refs = sorted(set(refs))
        claim_id = str(_det_uuid("claim", [str(run_id), kind, claim_type, statement, dedup_refs]))
        claim = {
            "schema_version": SCHEMA_VERSION,
            "claim_id": claim_id,
            "run_id": str(run_id),
            "snapshot_id": snapshot_id,
            "hypothesis_id": hyp_ids[kind],
            "claim_type": claim_type,
            "basis": basis,
            "statement": statement,
            "evidence_refs": dedup_refs,
            "derivation": derivation,
        }
        try:
            verifier.verify_claim(claim)
        except UngroundedClaimError as error:
            rejected_claims.append(f"{error}:{statement[:80]}")
            return None
        if not any(existing["claim_id"] == claim_id for existing in claims_by_hyp[kind]):
            claims_by_hyp[kind].append(claim)
        return claim_id

    # Gather structured signals from edges (when use_graph=True) or flat timeline (Ablation A).
    edge_by_type: dict[str, list[dict]] = {}
    for edge in edges:
        edge_by_type.setdefault(edge["type"], []).append(edge)

    event_types_present = {item.get("event_type") for item in timeline}
    verified_timeline_refs = {
        item["event_type"]: [
            ev["evidence_ref"] for ev in timeline
            if ev.get("event_type") == item.get("event_type") and ev.get("evidence_status_at_build") == "verified"
        ]
        for item in timeline
    }

    has_email_delivery = bool(edge_by_type.get("submitted_to")) if use_graph else bool(verified_timeline_refs.get("email.submitted"))
    has_link_access = bool(edge_by_type.get("link_access_observed")) if use_graph else bool(verified_timeline_refs.get("email.link_accessed"))
    has_assignment = bool(edge_by_type.get("assigned_to")) if use_graph else False
    has_process = bool(edge_by_type.get("started_process")) if use_graph else bool(verified_timeline_refs.get("process.created"))
    has_network = bool(edge_by_type.get("network_connection_observed")) if use_graph else bool(verified_timeline_refs.get("network.connection"))

    scanner_refs = observations.get("scanner_evidence_refs", [])
    conflict_refs = observations.get("conflict_evidence_refs", [])
    suspicious_proc_refs = observations.get("suspicious_process_refs", [])
    benign_only_endpoint = bool(observations.get("benign_only_endpoint", False))

    # Grounded claims for endpoint_compromise
    if use_graph:
        for edge_type, label in (
            ("submitted_to", "Email submission to recipient observed"),
            ("link_access_observed", "Link access to referenced URL observed"),
            ("assigned_to", "Recipient explicitly assigned to target host"),
            ("started_process", "Process creation observed on endpoint host"),
            ("network_connection_observed", "Outbound network connection observed from endpoint process"),
        ):
            for edge in edge_by_type.get(edge_type, []):
                add_claim(
                    "endpoint_compromise",
                    "supporting",
                    edge["basis"],
                    f"{label} ({edge_type}).",
                    edge["evidence_refs"],
                    edge.get("derivation"),
                )
    else:
        for ev_type, label in (
            ("email.submitted", "Email submission event observed in timeline"),
            ("email.link_accessed", "Link access event observed in timeline"),
            ("process.created", "Process creation event observed in timeline"),
            ("network.connection", "Network connection event observed in timeline"),
        ):
            refs = verified_timeline_refs.get(ev_type, [])
            if refs:
                add_claim("endpoint_compromise", "supporting", "direct_observation", f"{label}.", refs[:4])

    if suspicious_proc_refs:
        add_claim(
            "endpoint_compromise",
            "supporting",
            "derived",
            "Suspicious command/script interpreter execution observed in endpoint telemetry.",
            suspicious_proc_refs,
            {"method": "process_command_heuristic", "version": RULESET_VERSION},
        )

    # Counter-evidence & competing hypotheses claims
    if scanner_refs:
        add_claim(
            "endpoint_compromise",
            "refuting",
            "direct_observation",
            "Link access was classified as suspected automated scanner rather than confirmed human interaction.",
            scanner_refs,
        )
        add_claim(
            "benign_routine",
            "supporting",
            "direct_observation",
            "Automated security scanner access explains observed URL hit without user compromise.",
            scanner_refs,
        )

    if benign_only_endpoint and verified_timeline_refs.get("process.created"):
        add_claim(
            "benign_routine",
            "supporting",
            "derived",
            "Observed endpoint process telemetry reflects routine background activity without malicious indicators.",
            verified_timeline_refs["process.created"][:4],
            {"method": "routine_background_classifier", "version": RULESET_VERSION},
        )
        add_claim(
            "endpoint_compromise",
            "refuting",
            "derived",
            "No suspicious execution or phishing-linked host compromise observed in verified endpoint telemetry.",
            verified_timeline_refs["process.created"][:4],
            {"method": "routine_background_classifier", "version": RULESET_VERSION},
        )

    review_reasons = {item.get("reason") for item in review if isinstance(item, dict)}
    for item in review:
        reason = item.get("reason")
        item_refs = [ref for ref in item.get("evidence_refs", []) if ref in verifier.verified_refs]
        if not item_refs and verified_timeline_refs:
            first_refs = next((refs for refs in verified_timeline_refs.values() if refs), [])
            item_refs = first_refs[:2]
        if reason in {"shared_ip", "same_account_name", "nearby_cross_source_events"} and item_refs:
            add_claim(
                "false_correlation",
                "supporting",
                "derived",
                f"Ambiguous cross-entity signal ({reason}) may cause false attribution without independent verification.",
                item_refs,
                {"method": "review_collision_check", "version": RULESET_VERSION},
            )
            add_claim(
                "endpoint_compromise",
                "refuting",
                "derived",
                f"Attribution ambiguity ({reason}) weakens direct compromise inference.",
                item_refs,
                {"method": "review_collision_check", "version": RULESET_VERSION},
            )

    if conflict_refs:
        valid_conflict_refs = [ref for ref in conflict_refs if ref in verifier.verified_refs]
        if valid_conflict_refs:
            add_claim(
                "insufficient_visibility",
                "supporting",
                "direct_observation",
                "Conflicting source observations exist for the same native event identifier.",
                valid_conflict_refs,
            )

    # Gap notes
    blocking_gap_reasons = sorted({
        gap["reason"] for gap in gaps
        if isinstance(gap, dict) and gap.get("reason") in BLOCKING_GAP_REASONS
    })
    for reason in blocking_gap_reasons:
        add_claim(
            "insufficient_visibility",
            "gap_note",
            "coverage_gap",
            f"Evidence coverage gap detected: {reason}.",
            [f"gap:{reason}"],
        )

    # Validate any extra claims proposed by pluggable reasoner (Task 22)
    for proposed in extra_claims or []:
        kind = proposed.get("hypothesis_kind", "endpoint_compromise")
        add_claim(
            kind,
            proposed.get("claim_type", "contextual"),
            proposed.get("basis", "derived"),
            proposed.get("statement", ""),
            proposed.get("evidence_refs", []),
            proposed.get("derivation"),
        )

    # Sufficiency checklist evaluation
    is_endpoint_only_real = (
        ("otrf_sysmon" in connectors_present or "sysmon" in connectors_present)
        and "psl" not in connectors_present
        and "phishing_simulation_lab" not in connectors_present
    )
    if is_endpoint_only_real:
        # For endpoint-only real telemetry (OTRF APT29), ignore scenario_not_supplied & psl unavailable
        effective_blocking_gaps = [
            g for g in blocking_gap_reasons
            if g not in {"scenario_not_supplied", "source_evidence_unavailable", "network_connection_unobserved", "process_creation_unobserved"}
        ]
        key_facts_grounded = bool(suspicious_proc_refs) or (has_process and has_network and not benign_only_endpoint)
    else:
        effective_blocking_gaps = list(blocking_gap_reasons)
        if use_graph:
            key_facts_grounded = has_email_delivery and has_link_access and has_assignment and has_process and has_network
        else:
            key_facts_grounded = has_email_delivery and has_link_access and has_process and has_network

    source_coverage_complete = len(effective_blocking_gaps) == 0
    supporting_claims = [c for c in claims_by_hyp["endpoint_compromise"] if c["claim_type"] == "supporting"]
    refuting_claims = [c for c in claims_by_hyp["endpoint_compromise"] if c["claim_type"] == "refuting"]
    distinct_support_refs = {ref for c in supporting_claims for ref in c["evidence_refs"] if not ref.startswith("gap:")}
    independent_corroboration = len(distinct_support_refs) >= 2
    has_conflicts = bool(conflict_refs)
    has_ambiguity_refutation = bool(scanner_refs) or bool(review_reasons & {"shared_ip", "same_account_name"})
    no_unresolved_conflicts = not has_conflicts and not has_ambiguity_refutation

    checklist = {
        "key_facts_grounded": key_facts_grounded,
        "source_coverage_complete": source_coverage_complete,
        "independent_corroboration": independent_corroboration,
        "no_unresolved_conflicts": no_unresolved_conflicts,
    }

    if not use_sufficiency_gate:
        # Ablation C: no sufficiency gate — naively marks supported whenever endpoint activity exists
        if has_process or has_network or suspicious_proc_refs:
            verdict = "supported"
            effective_blocking_gaps = []
            recommended = []
        else:
            verdict = "not_supported_by_current_evidence"
            recommended = []
    else:
        if benign_only_endpoint and source_coverage_complete and not suspicious_proc_refs:
            verdict = "not_supported_by_current_evidence"
            recommended = []
        elif not source_coverage_complete or has_conflicts or (bool(review_reasons & {"shared_ip", "same_account_name"}) and key_facts_grounded):
            verdict = "needs_verification"
            recommended = _recommended_evidence_for_gaps(effective_blocking_gaps, has_conflicts, review_reasons)
        elif scanner_refs and not suspicious_proc_refs:
            verdict = "needs_verification" if not source_coverage_complete else "not_supported_by_current_evidence"
            recommended = _recommended_evidence_for_gaps(effective_blocking_gaps, has_conflicts, review_reasons) if verdict == "needs_verification" else []
        elif all(checklist.values()) and supporting_claims:
            verdict = "supported"
            recommended = []
        elif not has_process and not has_network and source_coverage_complete:
            verdict = "not_supported_by_current_evidence"
            recommended = []
        else:
            verdict = "needs_verification"
            recommended = _recommended_evidence_for_gaps(effective_blocking_gaps, has_conflicts, review_reasons)

    # Finalize competing hypothesis statuses
    hypotheses = []
    for kind in kinds:
        h_claims = claims_by_hyp[kind]
        h_claim_ids = [c["claim_id"] for c in h_claims]
        withdrawal_reason = None
        revision = 1
        if kind == "endpoint_compromise":
            if verdict == "supported":
                status = "supported"
                summary = "Verified cross-layer or endpoint evidence supports endpoint compromise within observed scope."
                open_q = []
            elif verdict == "not_supported_by_current_evidence":
                status = "withdrawn" if (scanner_refs or benign_only_endpoint) and supporting_claims else "refuted"
                if status == "withdrawn":
                    revision = 2
                    withdrawal_reason = "Counter-evidence (automated scanner or benign routine telemetry) refuted initial compromise lead."
                summary = "Current verified evidence within the observed window does not support endpoint compromise."
                open_q = []
            else:
                status = "inconclusive"
                summary = "Endpoint compromise cannot be confirmed due to missing coverage, conflicts, or attribution ambiguity."
                open_q = recommended
            expected_obs = [
                "verified email delivery and link interaction (phishing scenario)",
                "authoritative host assignment",
                "verified endpoint process creation and network activity",
            ]
        elif kind == "benign_routine":
            if verdict == "not_supported_by_current_evidence":
                status = "supported"
                summary = "Observed telemetry is consistent with routine activity or automated scanning."
            elif verdict == "supported":
                status = "refuted"
                summary = "Corroborated compromise chain refutes benign routine explanation."
            else:
                status = "active"
                summary = "Routine or benign activity remains a plausible alternative until open questions are resolved."
            expected_obs = ["known benign software/scanner classification", "absence of malicious execution chain"]
            open_q = [] if status != "active" else ["verify whether observed process matches approved baseline"]
        elif kind == "false_correlation":
            if review_reasons & {"shared_ip", "same_account_name", "nearby_cross_source_events"}:
                status = "active" if verdict != "supported" else "refuted"
                summary = "Shared IP, account name collision, or temporal proximity suggests possible false correlation."
            else:
                status = "refuted" if verdict == "supported" else "inconclusive"
                summary = "No cross-entity collision detected, though indirect correlation still requires scoped evidence."
            expected_obs = ["shared asset/IP or non-causal temporal proximity"]
            open_q = [] if status == "refuted" else ["disambiguate entity ownership across scopes"]
        elif kind == "insufficient_visibility":
            if effective_blocking_gaps or has_conflicts:
                status = "supported"
                summary = f"Visibility gaps or conflicts ({', '.join(effective_blocking_gaps or ['conflict'])}) block definitive closure."
            else:
                status = "refuted"
                summary = "Required telemetry sources and digests were verified for this investigation scope."
            expected_obs = ["missing source connector", "unverified source bytes", "unresolved assignment"]
            open_q = recommended if status == "supported" else []
        else:
            status = "inconclusive"
            summary = "Account compromise requires identity provider and session audit telemetry."
            expected_obs = ["identity provider sign-in anomaly", "session/token misuse"]
            open_q = ["collect identity provider audit logs"]

        hyp_doc = {
            "schema_version": SCHEMA_VERSION,
            "hypothesis_id": hyp_ids[kind],
            "run_id": str(run_id),
            "snapshot_id": snapshot_id,
            "kind": kind,
            "status": status,
            "revision": revision,
            "summary": summary,
            "expected_observations": expected_obs,
            "open_questions": open_q,
            "claim_ids": h_claim_ids,
            "withdrawal_reason": withdrawal_reason,
        }
        validate_event("hypothesis", hyp_doc)
        hypotheses.append(hyp_doc)

    all_claims = [c for kind in kinds for c in claims_by_hyp[kind]]
    sufficiency = {
        "schema_version": SCHEMA_VERSION,
        "run_id": str(run_id),
        "snapshot_id": snapshot_id,
        "verdict": verdict,
        "target_hypothesis_kind": "endpoint_compromise",
        "observed_scope": observed_scope,
        "checklist": checklist,
        "blocking_gaps": effective_blocking_gaps if verdict != "supported" else [],
        "recommended_evidence": recommended if verdict == "needs_verification" else [],
        "supporting_claim_ids": [c["claim_id"] for c in supporting_claims],
        "refuting_claim_ids": [c["claim_id"] for c in refuting_claims],
    }
    validate_event("sufficiency", sufficiency)
    return hypotheses, all_claims, sufficiency, rejected_claims
