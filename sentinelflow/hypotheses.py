"""Competing hypotheses engine, citation verifier, and deterministic sufficiency gate."""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta
from uuid import NAMESPACE_URL, UUID, uuid5

from sentinelflow.contracts import validate_event
from sentinelflow.lanl import CONNECTOR as LANL_CONNECTOR, IdentityTarget
from sentinelflow.serialization import json_line

RULESET_VERSION = "1.3.0"
IDENTITY_RULESET_VERSION = "1.4.0"
SCHEMA_VERSION = "1.0.0"

BLOCKING_GAP_REASONS = frozenset({
    "source_evidence_unavailable",
    "unverified_source_evidence",
    "canonical_payload_digest_mismatch",
    "scenario_assignment_unresolved",
    "scenario_assignment_missing_or_invalid",
    "scenario_link_access_unobserved",
    "scenario_not_supplied",
    "scenario_evidence_unavailable",
    "scenario_link_unmatched",
    "scenario_link_ambiguous",
    "process_creation_unobserved",
    "network_connection_unobserved",
    "botsv3_mail_endpoint_attribution_unverified",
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
    def from_snapshot(cls, snapshot: dict, timeline: list[dict], live_integrity: dict | None = None) -> CitationVerifier:
        timeline_refs = {
            item["evidence_ref"] for item in timeline if item["evidence_status_at_build"] == "verified"
        }
        verified = {
            item["evidence_ref"] for item in snapshot["input_manifest"]["evidence_index"]
            if item["integrity_at_build"] == "verified" and item["manifest_sha256"] and item["byte_sha256"]
            and (item["disposition"] in {"scenario", "conflict"} or item["evidence_ref"] in timeline_refs)
            and (live_integrity is None or live_integrity.get(item["evidence_ref"]) == "verified")
        }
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
    if "unverified_source_evidence" in gaps or "canonical_payload_digest_mismatch" in gaps or "scenario_evidence_unavailable" in gaps or "live_source_integrity_unverified" in gaps:
        recs.append("re-acquire intact original source bytes and verify SHA-256 against authoritative log store")
    if "process_creation_unobserved" in gaps:
        recs.append("collect Sysmon Event ID 1 process creation logs for the observed network-connecting process")
    if "network_connection_unobserved" in gaps:
        recs.append("collect network/proxy/DNS telemetry for the observed process execution window")
    if "smtp_acceptance_unobserved" in gaps:
        recs.append("collect SMTP acceptance for the scoped message and recipient")
    if "independent_corroboration_unobserved" in gaps:
        recs.append("collect an additional telemetry source tied to the same scoped activity")
    if "botsv3_mail_endpoint_attribution_unverified" in gaps:
        recs.append("verify recipient-to-host assignment and link or attachment activity using independent telemetry")
    if "scoped_investigation_chain_unverified" in gaps:
        recs.append("join access, assignment, process creation and network telemetry for the same scoped entities")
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


def _phishing_chain(edge_by_type, timeline, scanner_refs):
    """Find SMTP acceptance, link access and host activity on one ordered, scoped path."""
    events = {item["evidence_ref"]: item for item in timeline if item["occurred_at"]}
    scanners = set(scanner_refs)

    def event_times(edge, event_type, *entities):
        return [
            (ref, datetime.fromisoformat(events[ref]["occurred_at"]))
            for ref in edge["evidence_refs"] if ref in events and ref not in scanners
            and events[ref]["event_type"] == event_type
            and set(entities).issubset(events[ref]["entity_ids"])
        ]

    assignments = {edge["from"]: edge["to"] for edge in edge_by_type.get("assigned_to", [])}
    links = {}
    for edge in edge_by_type.get("link_access_observed", []):
        links.setdefault(edge["from"], []).append(edge)
    processes = {}
    for edge in edge_by_type.get("started_process", []):
        processes.setdefault(edge["from"], []).append(edge)
    connections = {}
    for edge in edge_by_type.get("network_connection_observed", []):
        connections.setdefault(edge["from"], []).append(edge)
    def endpoint_activity(host, access_at):
        for started in processes.get(host, []):
            process = started["to"]
            for process_ref, process_at in event_times(started, "process.created", host, process):
                if not timedelta(0) <= process_at - access_at <= timedelta(minutes=5):
                    continue
                for network in connections.get(process, []):
                    for connection_ref, connection_at in event_times(network, "network.connection", process):
                        if timedelta(0) <= connection_at - process_at <= timedelta(minutes=5):
                            return {process_ref, connection_ref}
        return set()

    for delivery in edge_by_type.get("smtp_accepted_for", []):
        message, recipient = delivery["from"], delivery["to"]
        host = assignments.get(recipient)
        if host is None:
            continue
        accepted = event_times(delivery, "email.delivery_accepted", message, recipient)
        for link in links.get(message, []):
            for access_ref, access_at in event_times(link, "email.link_accessed", message, recipient):
                accepted_ref = next((ref for ref, at in accepted if at <= access_at), None)
                if accepted_ref:
                    endpoint_refs = endpoint_activity(host, access_at)
                    if endpoint_refs:
                        return {accepted_ref, access_ref, *endpoint_refs}
    return set()


def _independent_sources(snapshot, refs):
    """Require independent telemetry producers and byte-distinct observations."""
    origins = {}
    for item in snapshot["input_manifest"]["evidence_index"]:
        if item["evidence_ref"] not in refs or item["disposition"] != "accepted":
            continue
        origin = item["origin"] or {}
        identity = origin.get("identity") or {}
        connector = origin.get("connector")
        producer = identity.get("registration_id") or origin.get("source_instance_id")
        if connector and producer and item["byte_sha256"]:
            origins.setdefault((connector, producer), set()).add(item["byte_sha256"])
    return len(origins) >= 2 and len(set().union(*origins.values())) >= 2


def _endpoint_alert_chain(snapshot: dict, payloads: dict, verified_refs: frozenset[str]) -> set[str]:
    """Match a registered detector to an unambiguous, independently observed endpoint flow."""
    starts = defaultdict(list)
    connections = defaultdict(list)
    alerts = []
    flow_fields = ("protocol", "source_ip", "source_port", "destination_ip", "destination_port")
    for entry in snapshot["input_manifest"]["evidence_index"]:
        ref = entry["evidence_ref"]
        if ref not in verified_refs or ref not in payloads or entry["disposition"] != "accepted":
            continue
        origin = entry["origin"] or {}
        source = origin.get("identity") or {}
        connector = origin.get("connector")
        if source.get("ownership") != "registered" or connector not in {"otrf_sysmon", "network_sensor"}:
            continue
        event = payloads[ref]
        attrs = event["attributes"]
        at = datetime.fromisoformat(event["time"]["event_time"])
        scope = (source["scope_id"], source["tenant"])
        if connector == "otrf_sysmon":
            process = (source["instance_id"], attrs["agent_id"].casefold(), attrs["process_guid"])
            if event["event_type"] == "process.created":
                starts[process].append((at, ref))
            elif event["event_type"] == "network.connection" and attrs.get("initiated") is not False:
                flow = (scope, *(attrs[field] for field in flow_fields))
                connections[flow].append((at, ref, process, attrs.get("initiated") is True))
        elif event["event_type"] == "network.alert" and (attrs["verdict"], attrs["confidence"]) == ("malicious", "high"):
            flow = (scope, *(attrs[field] for field in flow_fields))
            alerts.append((flow, at, ref))

    for flow, alert_at, alert_ref in sorted(alerts, key=lambda alert: (alert[1], alert[2])):
        matches = [item for item in connections[flow] if abs(item[0] - alert_at) <= timedelta(seconds=5)]
        if len(matches) != 1:
            continue
        connection_at, connection_ref, process, initiated = matches[0]
        candidates = [
            ref for at, ref in starts[process] if timedelta(0) <= connection_at - at <= timedelta(minutes=5)
        ]
        if initiated and len(candidates) == 1:
            refs = {candidates[0], connection_ref, alert_ref}
            if _independent_sources(snapshot, refs):
                return refs
    return set()


def ruleset_for_snapshot(snapshot: dict) -> str:
    target = (snapshot.get("scenario") or {}).get("identity_target")
    connectors = {item["connector"] for item in snapshot.get("input_manifest", {}).get("batches", [])}
    return IDENTITY_RULESET_VERSION if target is not None or connectors == {LANL_CONNECTOR} else RULESET_VERSION


def _evaluate_identity(run_id, snapshot, timeline, verifier, observations, payloads, conflict_pairs):
    scenario = snapshot.get("scenario") or {}
    target_data = scenario.get("identity_target")
    target = IdentityTarget.parse(target_data) if target_data and scenario["evidence_ref"] in verifier.verified_refs else None
    gaps = {"identity_independent_corroboration_unavailable"}
    recommendations = ["Obtain independently sourced identity or destination-host session telemetry for the same login."]
    if target is None:
        gaps.add("identity_target_not_supplied" if not target_data else "scenario_evidence_unavailable")
        recommendations.append("Supply or recover the scoped account, source host, destination host and dataset-relative second.")
    if any(value != "verified" for value in observations["evidence_integrity"].values()):
        gaps.add("live_source_integrity_unverified")
        recommendations.append("Recover original source bytes and verify the evidence integrity before re-running.")
    if conflict_pairs or observations.get("conflict_evidence_refs"):
        gaps.add("identity_conflicting_source_records")
        recommendations.append("Reconcile conflicting records that claim the same LANL source line.")

    matches = sorted(
        ((ref, payload) for ref, payload in payloads.items()
         if target is not None and ref in verifier.verified_refs
         and payload["event_type"] == "auth.lanl_observed" and target.matches(payload["attributes"])),
        key=lambda item: item[1]["attributes"]["source_line"],
    )
    success = next(((ref, item) for ref, item in matches if item["event_outcome"] == "success"), None)
    if target is not None and success is None:
        gaps.add("identity_target_success_unobserved")
        recommendations.append("Expand the authentication slice for the selected account, host pair and relative time.")

    snapshot_id = str(snapshot["snapshot_id"])
    observed_kind = "identity_network_logon"
    compromise_kind = "account_compromise"
    ids = {kind: str(_det_uuid("hypothesis", [str(run_id), kind])) for kind in (observed_kind, compromise_kind)}
    claims = []
    if success:
        ref, payload = success
        line = payload["attributes"]["source_line"]
        refs = sorted([ref, scenario["evidence_ref"]])
        claim = {
            "schema_version": SCHEMA_VERSION, "claim_id": str(_det_uuid("claim", [str(run_id), observed_kind, refs])),
            "run_id": str(run_id), "snapshot_id": snapshot_id, "hypothesis_id": ids[observed_kind],
            "claim_type": "supporting", "basis": "direct_observation",
            "statement": f"LANL authentication source line {line} records a successful network logon matching the scoped account, host direction and dataset-relative second.",
            "evidence_refs": refs, "derivation": None,
        }
        verifier.verify_claim(claim)
        claims.append(claim)

    hypotheses = []
    for kind in (observed_kind, compromise_kind):
        observed = kind == observed_kind
        item = {
            "schema_version": SCHEMA_VERSION, "hypothesis_id": ids[kind], "run_id": str(run_id), "snapshot_id": snapshot_id,
            "kind": kind, "status": "supported" if observed and success else "inconclusive", "revision": 1,
            "summary": ("Verified source records contain the targeted successful network logon." if success
                        else "The available scoped evidence does not establish the targeted successful network logon.")
                       if observed else "The authenticity and authorization of the login remain unresolved.",
            "expected_observations": ["Scoped successful network logon"] if observed else ["Independent identity or host session evidence"],
            "open_questions": [] if observed and success else ["Is there corroborating evidence within the selected scope?"],
            "claim_ids": [claim["claim_id"] for claim in claims] if observed else [],
            "withdrawal_reason": None,
        }
        validate_event("hypothesis", item)
        hypotheses.append(item)
    times = [item["occurred_at"] for item in timeline if item.get("occurred_at")]
    sufficiency = {
        "schema_version": SCHEMA_VERSION, "run_id": str(run_id), "snapshot_id": snapshot_id,
        "verdict": "needs_verification", "target_hypothesis_kind": compromise_kind,
        "observed_scope": {
            "connectors_present": sorted({item["connector"] for item in snapshot["input_manifest"]["batches"]}),
            "connectors_missing": [], "event_count": len(timeline),
            "earliest_utc": times[0] if times else None, "latest_utc": times[-1] if times else None,
        },
        "checklist": {
            "key_facts_grounded": success is not None, "source_coverage_complete": False,
            "independent_corroboration": False, "no_unresolved_conflicts": "identity_conflicting_source_records" not in gaps,
        },
        "blocking_gaps": sorted(gaps), "recommended_evidence": recommendations,
        "supporting_claim_ids": [], "refuting_claim_ids": [],
    }
    validate_event("sufficiency", sufficiency)
    return hypotheses, claims, sufficiency, []


def evaluate_hypotheses_and_sufficiency(
    *,
    run_id: UUID,
    snapshot: dict,
    timeline: list[dict],
    verifier: CitationVerifier,
    observations: dict,
    verified_payloads: dict,
    verified_conflict_pairs: tuple[tuple[str, str], ...],
    extra_claims: list[dict] | None = None,
    use_graph: bool = True,
    use_competing_hypotheses: bool = True,
    use_sufficiency_gate: bool = True,
) -> tuple[list[dict], list[dict], dict, list[str]]:
    """Build grounded claims, update competing hypotheses, and run the sufficiency gate."""
    if ruleset_for_snapshot(snapshot) == IDENTITY_RULESET_VERSION:
        return _evaluate_identity(run_id, snapshot, timeline, verifier, observations,
                                  verified_payloads, verified_conflict_pairs)
    snapshot_id = str(snapshot["snapshot_id"])
    edges = [
        edge for edge in snapshot["edges"] if edge["evidence_refs"]
        and all(ref in verifier.verified_refs for ref in edge["evidence_refs"])
    ] if use_graph else []
    gaps = snapshot.get("gaps", [])
    review = snapshot.get("review", [])
    evidence_items = snapshot.get("evidence", [])
    connectors_present = sorted({
        item["connector"] for item in evidence_items if item.get("kind") == "event" and item.get("connector")
    } | {
        item["source_type"] for item in timeline if item.get("source_type")
    })
    is_endpoint_only_real = (
        ("otrf_sysmon" in connectors_present or "sysmon" in connectors_present)
        and "psl" not in connectors_present
        and "phishing_simulation_lab" not in connectors_present
    )
    relevant_gaps = [
        gap for gap in gaps
        if not (is_endpoint_only_real and (
            gap["reason"] == "scenario_not_supplied"
            or (gap["reason"] == "source_evidence_unavailable" and gap.get("connector") in {"psl", "wazuh"})
        ))
    ]
    expected_connectors = {"psl", "wazuh"} if ("psl" in connectors_present or "phishing_simulation_lab" in connectors_present) else set(connectors_present)
    connectors_missing = sorted(
        {gap["connector"] for gap in relevant_gaps if gap.get("reason") == "source_evidence_unavailable" and gap.get("connector")}
        | (expected_connectors - set(connectors_present) - ({"psl"} if "phishing_simulation_lab" in connectors_present else set()))
    )

    times = [item["occurred_at"] for item in timeline if item.get("occurred_at")]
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

    verified_timeline = [item for item in timeline if item["evidence_ref"] in verifier.verified_refs]
    verified_timeline_refs = {}
    for item in verified_timeline:
        verified_timeline_refs.setdefault(item["event_type"], []).append(item["evidence_ref"])

    for event_type, statement in (
        ("email.smtp_transaction_observed", "An SMTP sensor recorded a message transaction."),
        ("email.trace_observed", "A mail trace recorded a message status for a recipient."),
        ("file.created", "A Sysmon file creation event was recorded on an endpoint."),
        ("network.flow_observed", "A Sysmon event recorded a flow for an endpoint process."),
    ):
        refs = verified_timeline_refs.get(event_type, [])
        if refs:
            add_claim("endpoint_compromise", "contextual", "direct_observation", statement, refs[:4])

    has_email_delivery = bool(edge_by_type.get("smtp_accepted_for")) if use_graph else bool(verified_timeline_refs.get("email.delivery_accepted"))
    has_link_access = bool(edge_by_type.get("link_access_observed")) if use_graph else bool(verified_timeline_refs.get("email.link_accessed"))
    has_process = bool(edge_by_type.get("started_process")) if use_graph else bool(verified_timeline_refs.get("process.created"))
    has_network = bool(edge_by_type.get("network_connection_observed")) if use_graph else bool(verified_timeline_refs.get("network.connection"))

    scanner_refs = observations.get("scanner_evidence_refs", [])
    has_conflicts = any(
        item["disposition"] == "conflict" for item in snapshot["input_manifest"]["evidence_index"]
    )
    suspicious_proc_refs = observations.get("suspicious_process_refs", [])
    benign_only_endpoint = bool(observations.get("benign_only_endpoint", False))

    scoped_refs = _phishing_chain(edge_by_type, verified_timeline, scanner_refs) if use_graph else set()
    if scoped_refs:
        assignment_refs = {
            ref for edge in edge_by_type.get("assigned_to", []) for ref in edge["evidence_refs"]
        }
        add_claim(
            "endpoint_compromise", "supporting", "derived",
            "SMTP acceptance, link access and endpoint activity form an ordered chain across scoped entities.",
            sorted(scoped_refs | assignment_refs),
            {"method": "scoped_phishing_chain", "version": RULESET_VERSION},
        )

    # Record observed facts even when the evidence cannot establish the full chain.
    if use_graph:
        for edge_type, claim_type, label in (
            ("submitted_to", "contextual", "Email submission to recipient observed"),
            ("smtp_accepted_for", "supporting", "SMTP server accepted the message for the recipient"),
            ("smtp_rejected_for", "contextual", "SMTP server rejected the message for the recipient"),
            ("link_access_observed", "supporting", "Link access to referenced URL observed"),
            ("assigned_to", "supporting", "Recipient explicitly assigned to target host"),
            ("started_process", "supporting", "Process creation observed on endpoint host"),
            ("network_connection_observed", "supporting", "Network connection observed for endpoint process"),
        ):
            for edge in edge_by_type.get(edge_type, []):
                add_claim(
                    "endpoint_compromise",
                    "contextual" if scoped_refs and edge_type != "assigned_to"
                    and not (scoped_refs & set(edge["evidence_refs"])) else claim_type,
                    edge["basis"],
                    f"{label} ({edge_type}).",
                    edge["evidence_refs"],
                    edge.get("derivation"),
                )
    else:
        for ev_type, claim_type, label in (
            ("email.submitted", "contextual", "Email submission event observed in timeline"),
            ("email.delivery_accepted", "supporting", "SMTP acceptance event observed in timeline"),
            ("email.delivery_rejected", "contextual", "SMTP rejection event observed in timeline"),
            ("email.link_accessed", "supporting", "Link access event observed in timeline"),
            ("process.created", "supporting", "Process creation event observed in timeline"),
            ("network.connection", "supporting", "Network connection event observed in timeline"),
        ):
            refs = verified_timeline_refs.get(ev_type, [])
            if refs:
                add_claim("endpoint_compromise", claim_type, "direct_observation", f"{label}.", refs[:4])

    if suspicious_proc_refs:
        add_claim(
            "endpoint_compromise",
            "contextual",
            "derived",
            "An interpreter heuristic matched the cited process metadata.",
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
            "Suspected automated scanner access is a plausible explanation for the observed URL hit.",
            scanner_refs,
        )

    if benign_only_endpoint and verified_timeline_refs.get("process.created"):
        add_claim(
            "benign_routine",
            "contextual",
            "derived",
            "The cited process metadata returned no match for the interpreter heuristic.",
            verified_timeline_refs["process.created"][:4],
            {"method": "process_command_heuristic", "version": RULESET_VERSION},
        )
        add_claim(
            "endpoint_compromise",
            "contextual",
            "derived",
            "The interpreter heuristic returned no match on the cited process events. The check covers those events only.",
            verified_timeline_refs["process.created"][:4],
            {"method": "process_command_heuristic", "version": RULESET_VERSION},
        )

    review_reasons = {item.get("reason") for item in review if isinstance(item, dict)}
    node_refs = {node["entity_id"]: node["evidence_refs"] for node in snapshot["nodes"]}
    for item in review:
        reason = item.get("reason")
        refs = set(item.get("evidence_refs", []))
        for entity_id in item.get("entity_ids", []):
            refs.update(node_refs.get(entity_id, []))
        item_refs = sorted(refs & verifier.verified_refs)
        if reason == "botsv3_timestamp_discrepancy" and item_refs:
            add_claim(
                "insufficient_visibility", "contextual", "derived",
                "The producer event time differs from the corresponding Splunk time by more than 300 seconds.",
                item_refs,
                {"method": "compare_producer_and_splunk_times", "version": RULESET_VERSION},
            )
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
                "contextual" if reason == "nearby_cross_source_events" else "refuting",
                "derived",
                f"Attribution ambiguity ({reason}) weakens direct compromise inference.",
                item_refs,
                {"method": "review_collision_check", "version": RULESET_VERSION},
            )

    for original, conflict in verified_conflict_pairs:
        if {original, conflict} <= verifier.verified_refs:
            add_claim(
                "insufficient_visibility",
                "supporting",
                "derived",
                "The two cited source records differ for the same source event identity.",
                [original, conflict],
                {"method": "verified_source_conflict_pair", "version": RULESET_VERSION},
            )

    # Gap notes
    blocking_gap_reasons = sorted({
        gap["reason"] for gap in relevant_gaps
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

    # Endpoint-only gaps can describe missing individual process observations without blocking case closure.
    effective_blocking_gaps = [
        gap["reason"] for gap in relevant_gaps
        if gap["reason"] in BLOCKING_GAP_REASONS
        and not (is_endpoint_only_real and gap["reason"] in {"process_creation_unobserved", "network_connection_unobserved"})
    ]
    if any(status != "verified" for status in observations["evidence_integrity"].values()):
        effective_blocking_gaps.append("live_source_integrity_unverified")
    if observations["canonical_failures"]:
        effective_blocking_gaps.append("canonical_payload_digest_mismatch")
    if is_endpoint_only_real:
        corroboration_refs = _endpoint_alert_chain(snapshot, verified_payloads, verifier.verified_refs)
        key_facts_grounded = bool(suspicious_proc_refs or corroboration_refs)
        if corroboration_refs:
            add_claim(
                "endpoint_compromise", "supporting", "derived",
                "An independently observed high-confidence malicious network alert matches the outbound flow "
                "of a process with a verified start on the endpoint.",
                sorted(corroboration_refs),
                {"method": "registered_endpoint_network_alert", "version": RULESET_VERSION},
            )
    elif "botsv3_mail_endpoint_attribution_unverified" in effective_blocking_gaps:
        corroboration_refs = set()
        key_facts_grounded = False
    else:
        if not has_email_delivery:
            effective_blocking_gaps.append("smtp_acceptance_unobserved")
        if use_graph:
            corroboration_refs = scoped_refs
            key_facts_grounded = bool(corroboration_refs)
            if not key_facts_grounded and has_email_delivery and has_link_access and not scanner_refs:
                effective_blocking_gaps.append("scoped_investigation_chain_unverified")
        else:
            key_facts_grounded = has_email_delivery and has_link_access and has_process and has_network
            corroboration_refs = {
                ref for event_type in ("email.delivery_accepted", "email.link_accessed", "process.created", "network.connection")
                for ref in verified_timeline_refs.get(event_type, [])
            }

    independent_corroboration = _independent_sources(snapshot, corroboration_refs)
    has_endpoint_alert = is_endpoint_only_real and any(
        payload["event_type"] == "network.alert" and payload["attributes"]["verdict"] != "benign"
        for payload in verified_payloads.values()
    )
    if (key_facts_grounded or has_endpoint_alert) and not independent_corroboration:
        effective_blocking_gaps.append("independent_corroboration_unobserved")
    effective_blocking_gaps = sorted(set(effective_blocking_gaps))
    source_coverage_complete = not effective_blocking_gaps
    supporting_claims = [c for c in claims_by_hyp["endpoint_compromise"] if c["claim_type"] == "supporting"]
    refuting_claims = [c for c in claims_by_hyp["endpoint_compromise"] if c["claim_type"] == "refuting"]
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
        if benign_only_endpoint and source_coverage_complete and not suspicious_proc_refs and not has_conflicts:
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
        elif not has_process and not has_network and source_coverage_complete and not is_endpoint_only_real:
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
                "verified SMTP acceptance and link access (phishing scenario)",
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
                summary = "No blocking source coverage gaps were identified in the observed scope."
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
