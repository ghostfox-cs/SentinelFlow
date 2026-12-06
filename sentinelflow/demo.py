"""Run and verify the offline phishing investigation with bundled synthetic evidence."""

from __future__ import annotations

import argparse
import json
from hashlib import sha256
from pathlib import Path
from tempfile import NamedTemporaryFile
from uuid import UUID

from sqlalchemy import select, text
from sqlalchemy.exc import SQLAlchemyError

from sentinelflow.database import database_url, make_engine, make_session_factory
from sentinelflow.entities import parse_scenario
from sentinelflow.graph import build_graph
from sentinelflow.ingestion import CONNECTORS, stage_import
from sentinelflow.models import RegisteredSourceInstance, SourceImportBatch, SourceImportRow, SourceRegistration
from sentinelflow.packages import export_investigation_package, verify_investigation_package
from sentinelflow.reasoner import run_investigation
from sentinelflow.replay import REFERENCE_CASE
from sentinelflow.serialization import json_line, source_line_bytes
from sentinelflow.source_registry import observed_source, register_source

DEMO_CASE_ID = "phishing-demo"
DEMO_TENANT = "sentinelflow-synthetic-demo"


def _demo_source(session, connector, scope, first_line):
    record = json.loads(first_line)
    producer, name = observed_source(connector, CONNECTORS[connector](record), record)
    instance_id = session.execute(
        select(RegisteredSourceInstance.id)
        .join(SourceRegistration, SourceRegistration.id == RegisteredSourceInstance.registration_id)
        .where(SourceRegistration.scope_id == scope, SourceRegistration.tenant == DEMO_TENANT,
               SourceRegistration.connector == connector, SourceRegistration.status == "active",
               RegisteredSourceInstance.producer_id == producer, RegisteredSourceInstance.producer_instance == name,
               RegisteredSourceInstance.status == "active", RegisteredSourceInstance.legacy_key.is_(None))
    ).scalar_one_or_none()
    if instance_id is None:
        registration = register_source(session, connector, scope, producer, name, tenant=DEMO_TENANT,
                                       actor="phishing-demo", reason="Bundled offline synthetic evidence")
        instance_id = UUID(registration["instance_id"])
    return instance_id, producer


def _demo_batch(session, connector, scope, instance_id, source):
    name = f"phishing-demo-{connector}.jsonl"
    lines = source.splitlines(keepends=True)
    batches = session.scalars(select(SourceImportBatch.id).where(
        SourceImportBatch.connector == connector, SourceImportBatch.input_name == name,
        SourceImportBatch.source_bindings.contains([{"instance_id": str(instance_id)}]),
    )).all()
    expected = [source_line_bytes(line) for line in lines]
    for batch_id in batches:
        retained = session.execute(
            select(SourceImportRow.raw_bytes, SourceImportRow.status, SourceImportRow.line_number)
            .where(SourceImportRow.batch_id == batch_id).order_by(SourceImportRow.line_number)
        ).all()
        if retained == [(raw, "accepted", line) for line, raw in enumerate(expected, 1)]:
            return batch_id
    imported = stage_import(session, connector, lines, name, instance_id=instance_id, scope=scope)
    if imported["accepted"] != len(lines):
        raise ValueError(f"Bundled {connector} evidence could not be imported or reused exactly")
    return UUID(imported["batch_id"])


def _investigate_demo(session):
    psl_source = (REFERENCE_CASE / "psl.jsonl").read_bytes().rstrip(b"\r\n") + b"\n"
    psl_source += (REFERENCE_CASE / "smtp-accepted.jsonl").read_bytes()
    wazuh_source = (REFERENCE_CASE / "wazuh.jsonl").read_bytes()
    scenario_raw = (REFERENCE_CASE / "scenario.json").read_bytes()
    fixture_bytes = (psl_source, wazuh_source, scenario_raw)
    fixture_digest = sha256(json_line([source.hex() for source in fixture_bytes])).hexdigest()
    scope = f"{DEMO_CASE_ID}-{fixture_digest}"
    # The source lookup, batch reuse and investigation form a single transaction.
    session.execute(text("SELECT pg_advisory_xact_lock(hashtextextended(:scope, 0))"), {"scope": scope})
    psl_instance, _ = _demo_source(session, "psl", scope, psl_source.splitlines()[0])
    wazuh_instance, wazuh_producer = _demo_source(session, "wazuh", scope, wazuh_source.splitlines()[0])
    psl_batch = _demo_batch(session, "psl", scope, psl_instance, psl_source)
    wazuh_batch = _demo_batch(session, "wazuh", scope, wazuh_instance, wazuh_source)
    scenario_payload = json.loads(scenario_raw)
    scenario_payload["case_id"] = DEMO_CASE_ID
    scenario_payload["assignment"].update(wazuh_source_id=wazuh_producer, source_instance_id=str(wazuh_instance))
    scenario = parse_scenario(json_line(scenario_payload), "phishing-demo-scenario.json")
    snapshot = build_graph(session, [psl_batch, wazuh_batch], scenario)
    snapshot_id = UUID(snapshot["snapshot_id"])
    investigation = run_investigation(session, snapshot_id)
    package = export_investigation_package(session, snapshot_id)
    replay = verify_investigation_package(package, expected_snapshot_sha256=snapshot["snapshot_sha256"])
    if investigation["sufficiency"]["verdict"] != "supported" or not replay["passed"]:
        raise ValueError("Synthetic investigation or report verification did not pass")
    return {
        "case_id": snapshot["case_id"],
        "snapshot_id": snapshot["snapshot_id"],
        "analyst_path": f"/analyst?snapshot={snapshot['snapshot_id']}",
        "snapshot_sha256": snapshot["snapshot_sha256"],
        "run_id": investigation["run_id"],
        "verdict": investigation["sufficiency"]["verdict"],
        "hypotheses_count": len(investigation["hypotheses"]),
        "claims_count": len(investigation["claims"]),
        "budget_used": investigation["budget_used"],
        "package_sha256": package["package_sha256"],
        "offline_replay_verification": replay,
    }, package


def _write_output(path: Path | None, content: str):
    if path is None:
        return
    staged = None
    try:
        with NamedTemporaryFile(dir=path.parent, prefix=f".{path.name}.", delete=False) as stream:
            staged = Path(stream.name)
            stream.write(content.encode("utf-8"))
        staged.replace(path)
    finally:
        if staged is not None:
            staged.unlink(missing_ok=True)


def run_demo(session, *, package_out: Path | None = None) -> dict:
    result, package = _investigate_demo(session)
    _write_output(package_out, json.dumps(package, indent=2) + "\n")
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--package-out", type=Path, help="Write the verified investigation package JSON")
    parser.add_argument("--report-out", type=Path, help="Write the verified Markdown report")
    args = parser.parse_args()
    if args.package_out and args.report_out and args.package_out.resolve() == args.report_out.resolve():
        parser.error("The report and package must use different paths")
    try:
        engine = make_engine(database_url())
        try:
            with make_session_factory(engine).begin() as session:
                result, package = _investigate_demo(session)
        finally:
            engine.dispose()
        _write_output(args.package_out, json.dumps(package, indent=2) + "\n")
        _write_output(args.report_out, package["report_markdown"])
    except (OSError, ValueError, SQLAlchemyError) as error:
        parser.exit(2, f"Demo error: {error}\n")
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
