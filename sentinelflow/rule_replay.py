"""Capture and replay a Phase 2 investigation with frozen canonical inputs."""

from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path
from tempfile import NamedTemporaryFile
from uuid import UUID

from sentinelflow.contracts import validate_event
from sentinelflow.hypotheses import ruleset_for_snapshot
from sentinelflow.packages import _verify_package, export_investigation_package
from sentinelflow.policy import (
    LEGACY_REPLAY_POLICY_VERSION, POLICY_VERSION, investigation_evidence_scope, timeline_signals,
)
from sentinelflow.reasoner import (
    DeterministicRuleReasoner, RecordedMockReasoner, SkillRequest, evaluate_investigation,
)
from sentinelflow.serialization import canonical_payload_digest, json_line


REPLAY_VERSION = "1.0.0"
RULE_OPTIONS = ("use_graph", "use_competing_hypotheses", "use_sufficiency_gate")


def _inputs_digest(package_digest: str, inputs: dict) -> str:
    body = {"package_sha256": package_digest, "inputs": inputs}
    return sha256(b"sentinelflow:rule-replay:1.0.0\n" + json_line(body)).hexdigest()


def write_replay_bundle(session, run: dict, destination: Path) -> None:
    inputs = run["replay_inputs"]
    package = export_investigation_package(
        session, UUID(run["snapshot_id"]), run_id=UUID(run["run_id"]),
    )
    if package is None:
        raise ValueError("Investigation package is unavailable for replay capture")
    bundle = {
        "version": REPLAY_VERSION,
        "inputs_sha256": _inputs_digest(package["package_sha256"], inputs),
        "package": package,
        "inputs": inputs,
    }
    temporary = None
    try:
        # The opt-in replay bundle can contain sensitive canonical attributes.
        with NamedTemporaryFile(dir=destination.parent, prefix=".rule-replay-", delete=False) as stream:
            temporary = Path(stream.name)
            stream.write(json_line(bundle))
        temporary.replace(destination)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def _frozen_observations(snapshot: dict, timeline: list[dict], inputs: dict) -> dict:
    entries, refs = investigation_evidence_scope(snapshot, timeline)
    integrity = inputs["evidence_integrity"]
    if not isinstance(integrity, dict) or set(integrity) != refs or any(
        not isinstance(status, str) or not status for status in integrity.values()
    ):
        raise ValueError("Replay evidence integrity scope does not match the snapshot")
    for ref in refs:
        entry = entries.get(ref)
        missing_digest = not entry or not entry["manifest_sha256"] or not entry["byte_sha256"]
        if missing_digest != (integrity[ref] == "missing_frozen_digest"):
            raise ValueError("Replay evidence integrity contradicts the frozen digest")

    payloads = inputs["verified_payloads"]
    expected_rows = {
        row["evidence_ref"]: row for row in timeline
        if integrity[row["evidence_ref"]] == "verified" and row["evidence_status_at_build"] == "verified"
    }
    if not isinstance(payloads, dict) or set(payloads) != set(expected_rows):
        raise ValueError("Replay canonical payload coverage does not match the evidence observations")
    canonical_digests = snapshot["input_manifest"]["canonical_event_digests"]
    for ref, row in expected_rows.items():
        payload = payloads[ref]
        validate_event("canonical", payload)
        event_id = row["event_id"]
        batch_id, line = ref.rsplit(":", 1)
        if (
            canonical_payload_digest(event_id, batch_id, int(line), payload) != canonical_digests.get(event_id)
            or payload["raw_event"]["payload_sha256"].lower() != entries[ref]["byte_sha256"]
        ):
            raise ValueError("Replay canonical payload does not match its frozen digest")

    canonical_failures = [
        row["evidence_ref"] for row in timeline
        if integrity[row["evidence_ref"]] == "canonical_payload_digest_mismatch"
    ]
    if inputs["canonical_failures"] != canonical_failures:
        raise ValueError("Replay canonical failure list does not match the evidence outcomes")

    conflict_refs = {ref for ref, entry in entries.items() if entry["disposition"] == "conflict"}
    seen_conflicts = set()
    pairs = []
    for original, conflict in inputs["verified_conflict_pairs"]:
        if (
            original not in payloads or conflict not in conflict_refs or integrity[conflict] != "verified"
            or conflict in seen_conflicts or entries[original]["disposition"] != "accepted"
            or entries[original]["event_id"] != entries[conflict]["event_id"]
            or entries[original]["byte_sha256"] == entries[conflict]["byte_sha256"]
        ):
            raise ValueError("Invalid replay source conflict pair")
        pairs.append((original, conflict))
        seen_conflicts.add(conflict)
    return {
        "evidence_integrity": dict(sorted(integrity.items())),
        "canonical_failures": canonical_failures,
        "verified_payloads": {ref: payloads[ref] for ref in expected_rows},
        "verified_conflict_pairs": tuple(pairs),
        "security_signals": timeline_signals(payloads),
        "conflict_evidence_refs": sorted(conflict_refs),
    }


def _replay_reasoner(selector: dict, reasoner_id: str):
    if selector["kind"] == "deterministic":
        flags = {key: selector[key] for key in ("fixed_order", "use_graph")}
        if any(type(value) is not bool for value in flags.values()):
            raise ValueError("Invalid deterministic replay selector options")
        reasoner = DeterministicRuleReasoner(**flags)
        if reasoner.reasoner_id != reasoner_id:
            raise ValueError("Replay selector does not match the investigation reasoner")
        return reasoner
    if selector["kind"] == "recorded_mock":
        requests = selector["requests"]
        claims = selector["claims"]
        if not isinstance(requests, list) or len(requests) > 16 or not isinstance(claims, list):
            raise ValueError("Invalid recorded mock replay inputs")
        return RecordedMockReasoner(
            reasoner_id=reasoner_id,
            planned_requests=[
                SkillRequest(**{
                    **request,
                    "snapshot_id": UUID(request["snapshot_id"]) if request["snapshot_id"] is not None else None,
                })
                for request in requests
            ],
            proposed_claims=claims,
        )
    raise ValueError("Unsupported replay reasoner")


def _comparison(package: dict, run: dict) -> dict:
    def stable_actions(actions):
        return [{key: value for key, value in action.items() if key not in {"at", "request_id"}}
                for action in actions]

    original = package["sufficiency"]
    replayed = run["sufficiency"]
    comparison = {
        key: original[key] == replayed[key] for key in
        ("verdict", "checklist", "blocking_gaps", "recommended_evidence", "observed_scope",
         "target_hypothesis_kind", "supporting_claim_ids", "refuting_claim_ids")
    }
    comparison.update(
        hypotheses=sorted(package["hypotheses"], key=lambda row: row["hypothesis_id"])
                   == sorted(run["hypotheses"], key=lambda row: row["hypothesis_id"]),
        claims=sorted(package["claims"], key=lambda row: row["claim_id"])
               == sorted(run["claims"], key=lambda row: row["claim_id"]),
        actions=stable_actions(package["actions"]) == stable_actions(run["actions"]),
        budget=package["budget"]["used"] == run["budget_used"],
    )
    return comparison


def replay_investigation_bundle(
    bundle: dict, *, expected_snapshot_sha256: str | None = None, allow_ungated: bool = False,
) -> dict:
    """Run the pinned policy and rules using the bundle alone and compare their output."""
    try:
        if bundle["version"] != REPLAY_VERSION:
            raise ValueError("Unsupported investigation replay bundle version")
        package = bundle["package"]
        inputs = bundle["inputs"]
        if bundle["inputs_sha256"] != _inputs_digest(package["package_sha256"], inputs):
            raise ValueError("Replay inputs checksum does not match the linked package")
        versions = package["versions"]
        policy_version = versions["policy_version"]
        if (
            policy_version not in (POLICY_VERSION, LEGACY_REPLAY_POLICY_VERSION)
            or versions["ruleset_version"] != ruleset_for_snapshot(package["snapshot"])
        ):
            raise ValueError("Replay requires the policy and ruleset versions recorded in the package")
        options = {key: inputs[key] for key in RULE_OPTIONS}
        if any(type(value) is not bool for value in options.values()):
            raise ValueError("Invalid investigation replay options")
        gated = options["use_sufficiency_gate"]
        if not gated and not allow_ungated:
            raise ValueError("Ungated research replay requires explicit opt-in")
        verification = _verify_package(
            package, expected_snapshot_sha256=expected_snapshot_sha256, require_sufficiency_gate=gated,
        )
        if not verification["passed"]:
            return {"passed": False, "reason": "package_verification_failed", "package_verification": verification}

        snapshot, timeline = package["snapshot"], package["timeline"]
        evidence = _frozen_observations(snapshot, timeline, inputs)
        run = evaluate_investigation(
            snapshot, timeline, evidence,
            run_id=UUID(package["run_id"]), created_at=datetime.now(UTC),
            budget_limit=package["budget"]["limit"],
            active_reasoner=_replay_reasoner(inputs["selector"], versions["reasoner_id"]),
            legacy_replay=policy_version == LEGACY_REPLAY_POLICY_VERSION,
            **options,
        )
        comparison = _comparison(package, run)
        comparison["rejected_claims"] = inputs["expected_rejected_claims"] == run["rejected_claims"]
    except (AttributeError, KeyError, TypeError) as error:
        raise ValueError("Malformed investigation replay bundle") from error
    return {
        "passed": all(comparison.values()),
        "snapshot_sha256": package["snapshot_sha256"],
        "run_id": package["run_id"],
        "sufficiency_gate_enabled": gated,
        "verdict": run["sufficiency"]["verdict"],
        "checklist": run["sufficiency"]["checklist"],
        "blocking_gaps": run["sufficiency"]["blocking_gaps"],
        "comparison": comparison,
    }
