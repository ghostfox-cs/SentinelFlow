"""Local operator commands for offline event ingestion and evidence verification."""

import argparse
import json
import os
import sys
from datetime import datetime
from pathlib import Path
from uuid import UUID

from sqlalchemy.exc import SQLAlchemyError

from sentinelflow.connectors import RejectedRow
from sentinelflow.database import database_url, make_engine, make_session_factory
from sentinelflow.entities import ScenarioError, read_scenario, resolve_entities
from sentinelflow.evidence import (
    EvidenceIntegrityError, catalog_detail, change_evidence, evidence_manifest, evidence_report,
    export_evidence, export_evidence_ref, lifecycle_audit, verify_evidence,
)
from sentinelflow.graph import build_graph, export_graph_scenario, export_snapshot, graph_snapshot
from sentinelflow.ingestion import CONNECTORS, export_canonical, import_report, stage_import
from sentinelflow.packages import export_investigation_package, verify_investigation_package
from sentinelflow.reasoner import run_investigation
from sentinelflow.rule_replay import replay_investigation_bundle, write_replay_bundle
from sentinelflow.serialization import json_line
from sentinelflow.source_registry import administer_source, register_source, source_audit


def utc_datetime(value: str) -> datetime:
    try:
        result = datetime.fromisoformat(value)
        if result.tzinfo is not None:
            return result
    except ValueError:
        pass
    raise argparse.ArgumentTypeError("Expected a timestamp with UTC offset")


def main() -> int:
    parser = argparse.ArgumentParser(prog="sentinelflow")
    parser.set_defaults(not_found="Import batch not found", lookup=None)
    commands = parser.add_subparsers(dest="command", required=True)
    for name in CONNECTORS:
        ingest = commands.add_parser(f"ingest-{name}", help=f"Import local {name.upper()} JSONL")
        ingest.add_argument("file", type=Path)
        ingest.add_argument("--source-instance", type=UUID)
        ingest.add_argument("--scope")
        ingest.add_argument("--require-registration", action="store_true")
        ingest.set_defaults(connector=name)

    for name, help_text, query in (
        ("import-report", "Read a saved batch manifest", import_report),
        ("export-canonical", "Export new canonical events as JSONL", export_canonical),
        ("evidence-manifest", "Locate the original evidence of a batch", evidence_manifest),
    ):
        lookup = commands.add_parser(name, help=help_text)
        lookup.add_argument("id", type=UUID, metavar="batch_id")
        lookup.set_defaults(lookup=query)

    report = commands.add_parser("evidence-report", help="Read a saved evidence verification result")
    report.add_argument("id", type=UUID, metavar="verification_id")
    report.set_defaults(lookup=evidence_report, not_found="Evidence verification not found")

    export = commands.add_parser("export-evidence", help="Export a verified source line as original bytes")
    export.add_argument("id", type=UUID, metavar="event_id")
    export.set_defaults(lookup=export_evidence, not_found="Canonical event not found")

    for name, lookup in (
        ("evidence-detail", catalog_detail),
        ("export-evidence-ref", export_evidence_ref),
        ("evidence-audit", lifecycle_audit),
    ):
        command = commands.add_parser(name)
        command.add_argument("id", metavar="evidence_ref")
        command.set_defaults(lookup=lookup, not_found="Evidence not found")
    lifecycle = commands.add_parser("evidence-lifecycle")
    lifecycle.add_argument("ref")
    lifecycle.add_argument("action", choices=["restrict", "restore", "purge", "hold", "release", "retention"])
    lifecycle.add_argument("--actor", required=True)
    lifecycle.add_argument("--reason", required=True)
    lifecycle.add_argument("--retention-until", type=utc_datetime)
    lifecycle.add_argument("--backup-expires-at", type=utc_datetime)
    lifecycle.set_defaults(not_found="Evidence not found")

    verify = commands.add_parser("verify-evidence", help="Verify the original evidence of a batch")
    verify.add_argument("batch_id", type=UUID)
    verify.add_argument("--file", type=Path, help="Also verify source lines in a local JSONL file")
    resolve = commands.add_parser("resolve-entities", help="Resolve and review entities in saved batches")
    resolve.add_argument("batch_ids", type=UUID, nargs="+", metavar="batch_id")
    resolve.add_argument("--scenario", type=Path, help="Supply case message-link evidence")
    graph = commands.add_parser("build-graph", help="Build and save an evidence graph from imported batches")
    graph.add_argument("batch_ids", type=UUID, nargs="+", metavar="batch_id")
    graph.add_argument("--supersedes", type=UUID, help="Link the prior snapshot in this case")
    graph.add_argument("--scenario", type=Path, help="Supply scenario link and assignment evidence")
    for name, help_text, query, error in (
        ("export-snapshot", "Verify and export a frozen investigation", export_snapshot, "Graph snapshot not found"),
        ("show-graph", "Read a saved graph", graph_snapshot, "Graph snapshot not found"),
        ("export-graph-scenario", "Export the original graph scenario", export_graph_scenario, "Graph scenario not found"),
        ("export-package", "Export a reproducible Phase 2 investigation package", export_investigation_package, "Investigation package not found"),
    ):
        lookup = commands.add_parser(name, help=help_text)
        lookup.add_argument("id", type=UUID, metavar="snapshot_id")
        lookup.set_defaults(lookup=query, not_found=error)
    verify_package = commands.add_parser("verify-package", help="Verify an investigation package offline")
    verify_package.add_argument("file", type=Path)
    verify_package.add_argument("--report", type=Path, help="Compare a standalone Markdown report with the package")
    verify_package.add_argument("--expected-snapshot-sha256")
    replay_package = commands.add_parser("replay-package", help="Rerun an investigation from an offline replay bundle")
    replay_package.add_argument("file", type=Path)
    replay_package.add_argument("--expected-snapshot-sha256")
    replay_package.add_argument("--allow-ungated", action="store_true", help="Allow replay of the ungated H3 research ablation")
    investigate = commands.add_parser("investigate", help="Run a Phase 2 competing-hypothesis investigation on a snapshot")
    investigate.add_argument("snapshot_id", type=UUID)
    investigate.add_argument("--budget", type=int, default=8)
    investigate.add_argument("--replay-bundle-out", type=Path, help="Capture canonical replay inputs in a private file")
    investigate.set_defaults(not_found="Graph snapshot not found")
    register = commands.add_parser("source-register")
    register.add_argument("connector", choices=sorted(CONNECTORS))
    register.add_argument("scope")
    register.add_argument("producer")
    register.add_argument("producer_instance")
    register.add_argument("--tenant")
    register.add_argument("--registration", type=UUID)

    admin = commands.add_parser("source-admin")
    admin.add_argument("instance", type=UUID)
    admin.add_argument("action", choices=["alias", "assignment-alias", "pause", "resume", "retire"])
    admin.add_argument("--producer")
    admin.add_argument("--producer-instance")
    admin.add_argument("--assignment-label")
    for command in (register, admin):
        command.add_argument("--actor", required=True)
        command.add_argument("--reason", required=True)
        command.set_defaults(not_found="Source instance not found")
    audit = commands.add_parser("source-audit")
    audit.add_argument("id", type=UUID, metavar="source_instance")
    audit.set_defaults(lookup=source_audit, not_found="Source instance not found")
    args = parser.parse_args()
    if args.command.startswith("ingest-") and args.source_instance is not None and args.scope is None:
        parser.error("--source-instance requires --scope")

    if args.command == "verify-package":
        try:
            package = json.loads(args.file.read_bytes())
            result = verify_investigation_package(package, expected_snapshot_sha256=args.expected_snapshot_sha256)
            if args.report is not None:
                matches = args.report.read_bytes() == package["report_markdown"].encode("utf-8")
                result["matches_report_file"] = matches
                result["passed"] = result["passed"] and result["report_verified"] is True and matches
        except (OSError, ValueError) as error:
            parser.exit(2, f"{error}\n")
        print(json.dumps(result, indent=2))
        return int(not result["passed"])

    if args.command == "replay-package":
        try:
            result = replay_investigation_bundle(
                json.loads(args.file.read_bytes()), expected_snapshot_sha256=args.expected_snapshot_sha256,
                allow_ungated=args.allow_ungated,
            )
        except (OSError, ValueError) as error:
            parser.exit(2, f"{error}\n")
        print(json.dumps(result, indent=2))
        return int(not result["passed"])

    try:
        engine = make_engine(database_url())
        try:
            with make_session_factory(engine).begin() as session:
                if args.lookup is not None:
                    result = args.lookup(session, args.id)
                elif args.command in {"resolve-entities", "build-graph"}:
                    scenario = read_scenario(args.scenario) if args.scenario is not None else None
                    if args.command == "build-graph":
                        result = build_graph(session, args.batch_ids, scenario, supersedes_snapshot_id=args.supersedes)
                    else:
                        result = resolve_entities(session, args.batch_ids, scenario)
                elif args.command == "investigate":
                    result = run_investigation(
                        session, args.snapshot_id, budget_limit=args.budget,
                        capture_replay=args.replay_bundle_out is not None,
                    )
                    if result is not None and args.replay_bundle_out is not None:
                        write_replay_bundle(session, result, args.replay_bundle_out)
                        del result["replay_inputs"]
                elif args.command == "source-register":
                    result = register_source(
                        session, args.connector, args.scope, args.producer, args.producer_instance,
                        actor=args.actor, reason=args.reason, tenant=args.tenant, registration_id=args.registration,
                    )
                elif args.command == "source-admin":
                    result = administer_source(session, args.instance, args.action, actor=args.actor,
                                               reason=args.reason, producer=args.producer,
                                               producer_instance=args.producer_instance,
                                               assignment_label=args.assignment_label)
                elif args.command == "evidence-lifecycle":
                    result = change_evidence(
                        session, args.ref, args.action, actor=args.actor, reason=args.reason,
                        retention_until=args.retention_until, backup_expires_at=args.backup_expires_at,
                    )
                elif args.command == "verify-evidence":
                    if args.file is None:
                        result = verify_evidence(session, args.batch_id)
                    else:
                        with args.file.open("rb") as stream:
                            result = verify_evidence(
                                session, args.batch_id, stream, source_name=args.file.name,
                            )
                else:
                    with args.file.open("rb") as stream:
                        result = stage_import(
                            session, args.connector, stream, args.file.name, instance_id=args.source_instance,
                            scope=args.scope, allow_local=not (args.require_registration or
                                os.environ.get("SENTINELFLOW_REQUIRE_SOURCE_REGISTRATION") == "1"),
                        )
        finally:
            engine.dispose()
    except RejectedRow as error:
        parser.exit(1, f"{error.code}: {error}\n")
    except EvidenceIntegrityError as error:
        parser.exit(1, f"{error}\n")
    except (OSError, ScenarioError) as error:
        parser.exit(2, f"{error}\n")
    except SQLAlchemyError as error:
        parser.exit(2, f"PostgreSQL error ({type(error).__name__}). Check the database and run migrations.\n")

    if result is None:
        parser.exit(2, f"{args.not_found}\n")
    if args.command == "export-canonical":
        for event in result:
            print(json_line(event).decode("ascii"), end="")
        return 0
    if args.command in {"export-evidence", "export-graph-scenario", "export-evidence-ref"}:
        sys.stdout.buffer.write(result)
        return 0

    print(json.dumps(result, indent=2))
    if args.command == "evidence-lifecycle":
        return int(result["status"] != "applied")
    if args.command == "verify-evidence":
        return {"passed": 0, "failed": 1, "empty": 2}[result["status"]]
    return int(args.command.startswith("ingest-") and bool(result["rejected"] or result["conflict"]))


if __name__ == "__main__":
    raise SystemExit(main())
