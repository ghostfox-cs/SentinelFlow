"""Export and offline-verify reproducible SentinelFlow Phase 2 investigation packages."""

from __future__ import annotations

from hashlib import sha256
from uuid import UUID

from sqlalchemy.orm import Session

from sentinelflow import __version__ as APP_VERSION
from sentinelflow.contracts import validate_event
from sentinelflow.graph import graph_snapshot
from sentinelflow.reasoner import latest_investigation
from sentinelflow.serialization import json_line
from sentinelflow.snapshots import code_revision

PACKAGE_SCHEMA_VERSION = "1.0.0"
PACKAGE_DOMAIN = b"sentinelflow:investigation-package:1.0.0\n"


def _package_digest(body: dict) -> str:
    payload = {key: value for key, value in body.items() if key != "package_sha256"}
    return sha256(PACKAGE_DOMAIN + json_line(payload)).hexdigest()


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


def export_investigation_package(session: Session, snapshot_id: UUID) -> dict | None:
    """Assemble and sign (SHA-256) a self-contained reproducible investigation package."""
    snapshot = graph_snapshot(session, snapshot_id)
    if snapshot is None:
        return None
    run = latest_investigation(session, snapshot_id)
    if run is None:
        return None
    body = {
        "schema_version": PACKAGE_SCHEMA_VERSION,
        "run_id": run["run_id"],
        "snapshot_id": snapshot["snapshot_id"],
        "snapshot_sha256": snapshot["snapshot_sha256"] or ("0" * 64),
        "case_id": snapshot.get("case_id"),
        "versions": {
            "application": APP_VERSION,
            "code_sha": code_revision(),
            "policy_version": run["policy_version"],
            "ruleset_version": run["ruleset_version"],
            "reasoner_id": run["reasoner_id"],
        },
        "sufficiency": run["sufficiency"],
        "hypotheses": run["hypotheses"],
        "claims": run["claims"],
        "actions": run["actions"],
        "evidence_index": snapshot.get("input_manifest", {}).get("evidence_index") or snapshot.get("evidence", []),
        "report_markdown": _render_markdown(snapshot, run),
    }
    package = {"package_sha256": _package_digest(body), **body}
    validate_event("package", package)
    return package


def verify_investigation_package(package: dict) -> dict:
    """Offline replay check of package digest, schema contract, and claim citation grounding."""
    validate_event("package", package)
    expected_digest = _package_digest(package)
    digest_ok = package.get("package_sha256") == expected_digest

    known_refs = {
        item.get("evidence_ref")
        for item in package.get("evidence_index", [])
        if isinstance(item, dict) and item.get("evidence_ref")
    }
    ungrounded = []
    for claim in package.get("claims", []):
        validate_event("claim", claim)
        refs = claim.get("evidence_refs", [])
        for ref in refs:
            if not ref.startswith("gap:") and ref not in known_refs:
                ungrounded.append({"claim_id": claim["claim_id"], "evidence_ref": ref})

    validate_event("sufficiency", package["sufficiency"])
    for hyp in package.get("hypotheses", []):
        validate_event("hypothesis", hyp)

    return {
        "passed": digest_ok and not ungrounded,
        "digest_verified": digest_ok,
        "claim_count": len(package.get("claims", [])),
        "ungrounded_citations": ungrounded,
        "verdict": package["sufficiency"]["verdict"],
    }
