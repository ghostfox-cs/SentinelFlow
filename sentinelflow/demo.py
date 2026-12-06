"""One-command end-to-end Phase 2 demonstration: ingest -> graph -> investigate -> package -> verify."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from uuid import UUID

from sqlalchemy.exc import SQLAlchemyError

from sentinelflow.database import database_url, make_engine, make_session_factory
from sentinelflow.entities import read_scenario
from sentinelflow.graph import build_graph
from sentinelflow.ingestion import stage_import
from sentinelflow.packages import export_investigation_package, verify_investigation_package
from sentinelflow.reasoner import run_investigation
from sentinelflow.replay import REFERENCE_CASE


def run_demo(session, *, package_out: Path | None = None) -> dict:
    psl_path = REFERENCE_CASE / "psl.jsonl"
    wazuh_path = REFERENCE_CASE / "wazuh.jsonl"
    scenario_path = REFERENCE_CASE / "scenario.json"

    psl_lines = psl_path.read_bytes().splitlines(keepends=True)
    psl_lines.extend((REFERENCE_CASE / "smtp-accepted.jsonl").read_bytes().splitlines(keepends=True))
    psl_batch = stage_import(session, "psl", psl_lines, psl_path.name)
    wazuh_batch = stage_import(session, "wazuh", wazuh_path.read_bytes().splitlines(keepends=True), wazuh_path.name)
    scenario = read_scenario(scenario_path)
    snapshot = build_graph(session, [UUID(psl_batch["batch_id"]), UUID(wazuh_batch["batch_id"])], scenario)
    snapshot_id = UUID(snapshot["snapshot_id"])
    investigation = run_investigation(session, snapshot_id)
    package = export_investigation_package(session, snapshot_id)
    replay_check = verify_investigation_package(package)
    if package_out is not None:
        package_out.write_text(json.dumps(package, indent=2) + "\n", encoding="utf-8")
    return {
        "case_id": snapshot["case_id"],
        "snapshot_id": snapshot["snapshot_id"],
        "run_id": investigation["run_id"],
        "verdict": investigation["sufficiency"]["verdict"],
        "hypotheses_count": len(investigation["hypotheses"]),
        "claims_count": len(investigation["claims"]),
        "budget_used": investigation["budget_used"],
        "package_sha256": package["package_sha256"],
        "offline_replay_verification": replay_check,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--package-out", type=Path, help="Optional path to write the verified investigation package JSON")
    args = parser.parse_args()
    try:
        engine = make_engine(database_url())
        try:
            with make_session_factory(engine).begin() as session:
                result = run_demo(session, package_out=args.package_out)
        finally:
            engine.dispose()
    except (OSError, ValueError, SQLAlchemyError) as error:
        parser.exit(2, f"Demo error: {error}\n")
    print(json.dumps(result, indent=2))
    return 0 if result["offline_replay_verification"]["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
