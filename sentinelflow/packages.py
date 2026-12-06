"""Export and offline-verify reproducible SentinelFlow Phase 2 investigation packages."""

from __future__ import annotations

from hashlib import sha256
from uuid import UUID

from sqlalchemy.orm import Session

from sentinelflow import __version__ as APP_VERSION
from sentinelflow.contracts import validate_event
from sentinelflow.graph import export_snapshot
from sentinelflow.hypotheses import CitationVerifier, UngroundedClaimError
from sentinelflow.reasoner import latest_investigation
from sentinelflow.serialization import json_line
from sentinelflow.snapshots import code_revision, snapshot_digest, snapshot_id_for_digest

PACKAGE_SCHEMA_VERSION = "1.2.0"


def _package_digest(body: dict) -> str:
    payload = {key: value for key, value in body.items() if key != "package_sha256"}
    domain = f"sentinelflow:investigation-package:{body['schema_version']}\n".encode("ascii")
    return sha256(domain + json_line(payload)).hexdigest()


def _render_markdown(snapshot: dict, run: dict) -> str:
    suff = run["sufficiency"]
    lines = [
        f"# SentinelFlow Investigation Report — {snapshot.get('case_id') or snapshot['snapshot_id']}",
        "",
        f"- **Snapshot ID**: `{snapshot['snapshot_id']}`",
        f"- **Run ID**: `{run['run_id']}`",
        f"- **Verdict**: `{suff['verdict']}` (`{suff['target_hypothesis_kind']}`)",
        f"- **Reasoner / Policy**: `{run['reasoner_id']}` / policy `{run['policy_version']}` / ruleset `{run['ruleset_version']}`",
        f"- **Budget**: {run['budget_used']} / {run['budget_limit']}",
        "",
        "## Competing Hypotheses",
        "",
    ]
    for hyp in run["hypotheses"]:
        lines.append(f"- **{hyp['kind']}** (`{hyp['status']}`, rev {hyp['revision']}): {hyp['summary']}")
        if hyp.get("withdrawal_reason"):
            lines.append(f"  - Withdrawal reason: {hyp['withdrawal_reason']}")
    lines.extend(["", "## Grounded Claims", ""])
    for claim in run["claims"]:
        refs = ", ".join(f"`{r}`" for r in claim["evidence_refs"])
        lines.append(f"- [{claim['claim_type']} / {claim['basis']}] {claim['statement']} (evidence: {refs})")
    if suff["blocking_gaps"]:
        lines.extend(["", "## Blocking Gaps", ""])
        for gap in suff["blocking_gaps"]:
            lines.append(f"- `{gap}`")
    if suff["recommended_evidence"]:
        lines.extend(["", "## Recommended Follow-Up Evidence", ""])
        for rec in suff["recommended_evidence"]:
            lines.append(f"- {rec}")
    lines.append("")
    return "\n".join(lines)


def export_investigation_package(session: Session, snapshot_id: UUID, *, run_id: UUID | None = None) -> dict | None:
    """Export the frozen investigation with an independently recomputable checksum."""
    frozen = export_snapshot(session, snapshot_id)
    if frozen is None:
        return None
    snapshot = frozen["snapshot"]
    run = latest_investigation(session, snapshot_id, run_id=run_id)
    if run is None:
        return None
    body = {
        "schema_version": PACKAGE_SCHEMA_VERSION,
        "run_id": run["run_id"],
        "snapshot_id": snapshot["snapshot_id"],
        "snapshot_sha256": snapshot["snapshot_sha256"],
        "case_id": snapshot.get("case_id"),
        "versions": {
            "application": APP_VERSION,
            "code_sha": code_revision(),
            "policy_version": run["policy_version"],
            "ruleset_version": run["ruleset_version"],
            "reasoner_id": run["reasoner_id"],
        },
        "budget": {"used": run["budget_used"], "limit": run["budget_limit"]},
        "sufficiency": run["sufficiency"],
        "hypotheses": run["hypotheses"],
        "claims": run["claims"],
        "actions": run["actions"],
        "evidence_index": snapshot["input_manifest"]["evidence_index"],
        **frozen,
        "report_markdown": _render_markdown(snapshot, run),
    }
    package = {"package_sha256": _package_digest(body), **body}
    validate_event("package", package)
    return package


def _verify_frozen_snapshot(package):
    snapshot, timeline = package["snapshot"], package["timeline"]
    validate_event("snapshot", {"snapshot": snapshot, "timeline": timeline})
    content = {
        key: value for key, value in snapshot.items()
        if key not in {"snapshot_id", "created_at", "snapshot_sha256"}
    }
    evidence = {item["evidence_ref"]: item for item in snapshot["evidence"]}
    bindings = [
        [edge["edge_id"], ref, evidence[ref].get("event_id"), evidence[ref]]
        for edge in snapshot["edges"] for ref in edge["evidence_refs"]
    ]
    digest = snapshot_digest(content, list(enumerate(timeline)), sorted(bindings, key=lambda row: row[:2]))
    return (
        digest == snapshot["snapshot_sha256"] == package["snapshot_sha256"]
        and str(snapshot_id_for_digest(digest)) == snapshot["snapshot_id"] == package["snapshot_id"]
        and snapshot["case_id"] == package["case_id"]
        and snapshot["input_manifest"]["evidence_index"] == package["evidence_index"]
        and snapshot["input_manifest"]["selected_event_ids"] == [item["event_id"] for item in timeline]
    )


def _verify_run_links(package, *, require_sufficiency_gate):
    run_id, snapshot_id = package["run_id"], package["snapshot_id"]
    sufficiency = package["sufficiency"]
    validate_event("sufficiency", sufficiency)
    claims = {item["claim_id"]: item for item in package["claims"]}
    hypotheses = {}
    for hyp in package["hypotheses"]:
        validate_event("hypothesis", hyp)
        hypotheses[hyp["hypothesis_id"]] = hyp
    if (len(hypotheses) != len(package["hypotheses"]) or len(claims) != len(package["claims"])
            or any(item["run_id"] != run_id or item["snapshot_id"] != snapshot_id
                   for item in [sufficiency, *hypotheses.values(), *claims.values()])):
        return False
    linked = {hyp_id: set() for hyp_id in hypotheses}
    for claim_id, claim in claims.items():
        if claim["hypothesis_id"] not in linked:
            return False
        linked[claim["hypothesis_id"]].add(claim_id)
    if any(set(hyp["claim_ids"]) != linked[hyp_id] for hyp_id, hyp in hypotheses.items()):
        return False

    targets = [hyp for hyp in hypotheses.values() if hyp["kind"] == sufficiency["target_hypothesis_kind"]]
    if len(targets) != 1:
        return False
    target = targets[0]
    for claim_type in ("supporting", "refuting"):
        expected = {claim_id for claim_id in target["claim_ids"] if claims[claim_id]["claim_type"] == claim_type}
        if set(sufficiency[f"{claim_type}_claim_ids"]) != expected:
            return False
    if sufficiency["verdict"] == "supported":
        return target["status"] == "supported" and (
            not require_sufficiency_gate or all(sufficiency["checklist"].values())
        )
    return target["status"] in {
        "needs_verification": {"inconclusive"},
        "not_supported_by_current_evidence": {"refuted", "withdrawn"},
    }[sufficiency["verdict"]]


def _verify_report(package: dict) -> bool:
    budget = package["budget"]
    used = [0, *(action.get("budget_used") for action in package["actions"])]
    if (any(type(value) is not int for value in used)
            or used != sorted(used) or used[-1] != budget["used"] or budget["used"] > budget["limit"]):
        return False
    run = {
        **package["versions"],
        "run_id": package["run_id"],
        "sufficiency": package["sufficiency"],
        "hypotheses": package["hypotheses"],
        "claims": package["claims"],
        "budget_used": budget["used"],
        "budget_limit": budget["limit"],
    }
    return package["report_markdown"] == _render_markdown(package["snapshot"], run)


def verify_investigation_package(package: dict, *, expected_snapshot_sha256: str | None = None) -> dict:
    """Verify package and frozen snapshot content offline, with an optional trusted snapshot digest."""
    return _verify_package(package, expected_snapshot_sha256=expected_snapshot_sha256)


def _verify_package(package: dict, *, expected_snapshot_sha256: str | None, require_sufficiency_gate: bool = True) -> dict:
    validate_event("package", package)
    digest_ok = package["package_sha256"] == _package_digest(package)
    result = {
        "passed": False,
        "digest_verified": digest_ok,
        "snapshot_verified": False,
        "run_links_verified": False,
        "report_verified": None,
        "claim_count": len(package["claims"]),
        "ungrounded_citations": [],
        "verdict": package["sufficiency"].get("verdict"),
    }
    if package["schema_version"] == "1.0.0":
        return {**result, "reason": "legacy_package_missing_snapshot_and_timeline"}

    try:
        snapshot_ok = _verify_frozen_snapshot(package)
        verifier = CitationVerifier.from_snapshot(package["snapshot"], package["timeline"])
        for claim in package["claims"]:
            validate_event("claim", claim)
            try:
                verifier.verify_claim(claim)
            except UngroundedClaimError as error:
                result["ungrounded_citations"].append({"claim_id": claim["claim_id"], "reason": str(error)})
        links_ok = _verify_run_links(package, require_sufficiency_gate=require_sufficiency_gate)
        report_ok = _verify_report(package) if package["schema_version"] == "1.2.0" else None
    except (KeyError, TypeError):
        return {**result, "reason": "invalid_snapshot_or_investigation_structure"}
    trusted_ok = expected_snapshot_sha256 is None or package["snapshot_sha256"] == expected_snapshot_sha256
    return {
        **result,
        "passed": digest_ok and snapshot_ok and links_ok and report_ok is not False
                  and trusted_ok and not result["ungrounded_citations"],
        "snapshot_verified": snapshot_ok,
        "run_links_verified": links_ok,
        "report_verified": report_ok,
        "matches_expected_snapshot_sha256": trusted_ok if expected_snapshot_sha256 is not None else None,
    }
