"""Replay and score the frozen synthetic SentinelFlow benchmark."""

import argparse
import json
from collections import Counter
from contextlib import contextmanager
from hashlib import sha256
from pathlib import Path
from xml.etree import ElementTree
from uuid import NAMESPACE_URL, UUID, uuid4, uuid5

from alembic import command
from alembic.config import Config
from alembic.script import ScriptDirectory
from sqlalchemy import select
from sqlalchemy.engine import make_url
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.schema import CreateSchema, DropSchema

from sentinelflow.contracts import ROOT
from sentinelflow.database import database_url, make_engine, make_session_factory
from sentinelflow.entities import read_scenario
from sentinelflow.evidence import EvidenceIntegrityError, export_evidence, verify_evidence
from sentinelflow.graph import build_graph, export_graph_scenario
from sentinelflow.ingestion import stage_import
from sentinelflow.models import CanonicalEvent, SourceImportRow
from sentinelflow.replay import REFERENCE_CASE
from sentinelflow.serialization import json_line
from sentinelflow.snapshots import code_revision

DATASET = ROOT / "fixtures/benchmark/v0.1"
FINDINGS = DATASET / "expected-findings.json"
FINDINGS_LOCK = DATASET / "findings-sha256.json"
FINDING_CATEGORIES = ("gaps", "review")
INPUT_FILES = (
    DATASET / "cases.json", DATASET / "expected.json", REFERENCE_CASE / "scenario.json",
    REFERENCE_CASE / "psl.jsonl", REFERENCE_CASE / "wazuh.jsonl",
)


def _mutate(record: dict, path: str, *, value=None, remove=False) -> None:
    *parents, field = path.split(".")
    for key in parents:
        record = record[key]
    if remove:
        del record[field]
    else:
        record[field] = value


def materialize(dataset: dict) -> dict[str, bytes]:
    baseline = {
        source: (REFERENCE_CASE / f"{source}.jsonl").read_bytes().splitlines(keepends=True)
        for source in ("psl", "wazuh")
    }
    rows = {}
    for name, recipe in dataset["rows"].items():
        source, line = recipe["reference"].split(":")
        raw = baseline[source][int(line) - 1]
        if len(recipe) > 1:
            record = json.loads(raw)
            if recipe.get("new_id"):
                field = "event_id" if source == "psl" else "id"
                record[field] = str(uuid5(NAMESPACE_URL, f"sentinelflow:benchmark:{dataset['seed']}:{name}"))
            for path, value in recipe.get("set", {}).items():
                _mutate(record, path, value=value)
            for path in recipe.get("remove", []):
                _mutate(record, path, remove=True)
            raw = json_line(record)
        rows[name] = raw
    return rows


def fixture_lock(dataset: dict, rows: dict[str, bytes]) -> dict:
    return {
        "version": dataset["version"],
        "seed": dataset["seed"],
        "files": {path.relative_to(ROOT).as_posix(): sha256(path.read_bytes()).hexdigest() for path in INPUT_FILES},
        "case_batches": {
            case["id"]: [sha256(b"".join(rows[name] for name in names)).hexdigest() for _, names in case["batches"]]
            for case in dataset["cases"]
        },
    }


def load_dataset() -> tuple[dict, dict, dict[str, bytes], dict]:
    dataset, gold = [json.loads(path.read_bytes()) for path in INPUT_FILES[:2]]
    rows = materialize(dataset)
    lock = fixture_lock(dataset, rows)
    if lock != json.loads((DATASET / "sha256.json").read_bytes()):
        raise ValueError("Benchmark fixture SHA-256 manifest mismatch")
    if dataset["version"] != gold["version"] or set(gold["cases"]) != {case["id"] for case in dataset["cases"]}:
        raise ValueError("Benchmark inputs and labels disagree on version or case IDs")
    findings_bytes = FINDINGS.read_bytes()
    findings_sha256 = sha256(findings_bytes).hexdigest()
    if json.loads(FINDINGS_LOCK.read_bytes()) != {FINDINGS.name: findings_sha256}:
        raise ValueError("Benchmark findings fixture SHA-256 manifest mismatch")
    findings = json.loads(findings_bytes)
    if findings["dataset_version"] != dataset["version"] or findings["cases"].keys() != gold["cases"].keys():
        raise ValueError("Benchmark findings labels disagree on version or case IDs")
    for case_id, labels in findings["cases"].items():
        case = gold["cases"][case_id]
        case["findings"] = {field: labels[field] for field in FINDING_CATEGORIES}
        if "canonical_attributes" in labels:
            case["attributes"] = {**case.get("attributes", {}), **labels["canonical_attributes"]}
    gold["findings_sha256"] = findings_sha256
    return dataset, gold, rows, lock


@contextmanager
def _case_sessions(url):
    schema = f"sf_benchmark_{uuid4().hex}"
    admin = make_engine(url)
    try:
        with admin.begin() as connection:
            connection.execute(CreateSchema(schema))
        try:
            scoped_url = make_url(url).update_query_dict({"options": f"-csearch_path={schema}"})
            engine = make_engine(scoped_url)
            try:
                config = Config(str(ROOT / "alembic.ini"))
                with engine.connect() as connection:
                    config.attributes["connection"] = connection
                    command.upgrade(config, "head")
                yield make_session_factory(engine)
            finally:
                engine.dispose()
        finally:
            with admin.begin() as connection:
                connection.execute(DropSchema(schema, cascade=True))
    finally:
        admin.dispose()


def _ratio(numerator: int, denominator: int) -> float | None:
    return numerator / denominator if denominator else None


def _metrics(*, tp: int, fp: int, fn: int) -> dict:
    return {
        "tp": tp, "fp": fp, "fn": fn,
        "precision_denominator": tp + fp, "recall_denominator": tp + fn,
        "precision": _ratio(tp, tp + fp), "recall": _ratio(tp, tp + fn),
    }


def score_predictions(expected, predicted) -> dict:
    expected, predicted = Counter(expected), Counter(predicted)
    return _metrics(
        tp=sum((expected & predicted).values()), fp=sum((predicted - expected).values()),
        fn=sum((expected - predicted).values()),
    )


def _finding_key(finding, aliases):
    normalized = dict(finding)
    for field in ("batch_id", "entity_id", "event_id", "evidence_ref"):
        if field in finding:
            value = finding[field]
            normalized[field] = aliases.get(value, value)
    for field in ("entity_ids", "event_ids", "evidence_refs", "recipient_candidates", "host_candidates"):
        if field in finding:
            normalized[field] = sorted(aliases.get(value, value) for value in finding[field])
    return json.dumps(normalized, sort_keys=True)


def _finding_diagnostics(counts):
    return [
        {"category": category, "finding": json.loads(finding), "count": count}
        for (category, finding), count in sorted(counts.items())
    ]


def _score_findings(expected, observed, aliases, diagnostics):
    gold = Counter((category, _finding_key(item, {}))
                   for category in FINDING_CATEGORIES for item in expected[category])
    predictions = Counter((category, _finding_key(item, aliases))
                          for category in FINDING_CATEGORIES for item in observed[category])
    duplicates = {key: count - 1 for key, count in predictions.items() if count > 1}
    if gold != predictions or duplicates:
        diagnostics.append({
            "check": "graph findings",
            "missing": _finding_diagnostics(gold - predictions),
            "unexpected": _finding_diagnostics(predictions - gold),
            "duplicates": _finding_diagnostics(duplicates),
        })
    return {
        **score_predictions(gold, predictions),
        "duplicates": sum(duplicates.values()),
    }


def _node_key(kind: str, native_id: str, scope: dict) -> tuple:
    return kind, native_id, tuple(sorted(scope.items()))


def _record_check(diagnostics: list, name: str, expected, actual) -> None:
    if expected != actual:
        diagnostics.append({"check": name, "expected": expected, "actual": actual})


def _imports(session, case, expected, rows, diagnostics):
    batches = {}
    origins = {}
    duplicates = 0
    counts = Counter()
    for number, (connector, names) in enumerate(case["batches"], 1):
        lines = [rows[name] for name in names]
        manifest = stage_import(session, connector, lines, f"{number}-{connector}.jsonl")
        batch_id = UUID(manifest["batch_id"])
        batches[batch_id] = lines
        _record_check(diagnostics, f"batch {number} row count", len(names), manifest["received"])
        for row in manifest["records"]:
            position = f"{number}:{row['line']}"
            status = expected.get(position, "accepted")
            name = names[row["line"] - 1]
            actual = row["status"]
            counts[actual] += 1
            if row["error_code"] is not None:
                actual += f":{row['error_code']}"
            _record_check(diagnostics, f"import {position}", status, actual)
            event_id = row["canonical_event_id"]
            if row["status"] == "accepted":
                origins[event_id] = name
            if status == "duplicate" and actual == status and origins.get(event_id) == name:
                duplicates += 1
            if row["status"] in {"duplicate", "conflict"} and event_id not in origins:
                diagnostics.append({"check": f"import {position} kept original", "actual": event_id})
    return batches, origins, duplicates, dict(counts)


def _timeline_key(event: CanonicalEvent) -> tuple:
    value = event.payload["time"]["event_time"]
    seconds, _, fraction = (value or "").removesuffix("Z").partition(".")
    return value is None, seconds, fraction, str(event.id)


def _check_events(session, case, labels, gold, origins, diagnostics):
    events = sorted(session.scalars(select(CanonicalEvent)), key=_timeline_key)
    names = [origins.get(str(event.id)) for event in events]
    _record_check(diagnostics, "canonical event order", labels["timeline"], names)
    for event, name in zip(events, names):
        record = event.payload
        if name in gold["event_keys"]:
            _record_check(diagnostics, f"{name} canonical fields", gold["event_keys"][name],
                          [record["event_type"], record["time"]["event_time"]])
        for key, value in labels.get("attributes", {}).get(name, {}).items():
            _record_check(diagnostics, f"{name} {key}", value, record["attributes"].get(key))
        if name and name == case.get("altered_row"):
            row = session.get(SourceImportRow, (event.origin_batch_id, event.origin_line_number))
            row.raw_bytes += b" "
    return len(events)


def _verify_sources(session, batches, labels, origins, event_count, diagnostics) -> tuple[dict, dict]:
    records = [
        record
        for batch_id, lines in batches.items()
        for record in verify_evidence(session, batch_id, lines)["records"]
    ]
    names = {record["evidence_id"]: origins.get(record["event_id"], record["event_id"]) for record in records}
    failed = sorted(names[record["evidence_id"]] for record in records if not record["verified"])
    _record_check(diagnostics, "evidence record count", event_count, len(records))
    _record_check(diagnostics, "failed raw verification", labels.get("failed_integrity", []), failed)
    for record in records:
        name = names[record["evidence_id"]]
        _record_check(diagnostics, f"{name} source link", "linked", record["link_status"])
        _record_check(diagnostics, f"{name} frozen source bytes", "verified", record["file"]["status"])
        if name in labels.get("failed_integrity", []):
            _record_check(diagnostics, f"{name} stored integrity", "hash_mismatch", record["stored"]["status"])
    return {
        "linked": sum(record["link_status"] == "linked" for record in records),
        "verified": len(records) - len(failed), "denominator": event_count, "failed": len(failed),
    }, names


def _verified_graph_evidence(session, graph) -> set[str]:
    verified = set()
    for item in graph["evidence"]:
        ref = item["evidence_ref"]
        event = item["kind"] == "event"
        try:
            raw = (
                export_evidence(session, UUID(item["event_id"])) if event
                else export_graph_scenario(session, UUID(graph["snapshot_id"]))
            )
        except EvidenceIntegrityError:
            continue
        if raw is not None and sha256(raw).hexdigest() == item["sha256"]:
            verified.add(ref)
    return verified


def _score_graph(session, graph, labels, gold, names, event_names, diagnostics) -> tuple[dict, dict, dict, dict]:
    verified = _verified_graph_evidence(session, graph)
    node_keys = {
        name: _node_key(kind, native_id, gold["scopes"][scope])
        for name, (kind, native_id, scope) in gold["node_keys"].items()
    }
    expected_nodes = {node_keys[name]: refs for name, refs in labels["nodes"].items()}
    observed_nodes = {}
    for node in graph["nodes"]:
        key = _node_key(node["entity_type"], node["native_id"], node["scope"])
        observed_nodes[node["entity_id"]] = key
        if key in expected_nodes:
            # Individual nodes can also cite a source that does not back an edge.
            refs = [names.get(ref, ref) for ref in node["evidence_refs"]]
            _record_check(diagnostics, f"node evidence {key[:2]}", sorted(expected_nodes[key]), sorted(refs))

    expected_edges = {
        (node_keys[source], relation, node_keys[target]): (basis, refs, attributes)
        for name in labels["edges"]
        for source, relation, target, basis, refs, attributes in [gold["edge_keys"][name]]
    }
    observed_edges = []
    covered = 0
    for edge in graph["edges"]:
        key = observed_nodes.get(edge["from"]), edge["type"], observed_nodes.get(edge["to"])
        observed_edges.append(key)
        refs = edge["evidence_refs"]
        if refs and set(refs) <= verified and edge["verification_status"] == "supported":
            covered += 1
        if key in expected_edges:
            basis, expected_refs, attributes = expected_edges[key]
            _record_check(diagnostics, f"{edge['type']} basis", basis, edge["basis"])
            _record_check(diagnostics, f"{edge['type']} attributes", attributes, edge["attributes"])
            _record_check(diagnostics, f"{edge['type']} evidence", sorted(expected_refs),
                          sorted(names.get(ref) or ref for ref in refs))
            if basis == "derived" and not all((edge.get("derivation") or {}).get(key) for key in ("method", "version")):
                diagnostics.append({"check": f"{edge['type']} derivation", "actual": edge.get("derivation")})

    _record_check(diagnostics, "forbidden relationship types", [],
                  sorted(set(gold["forbidden_relations"]) & {edge["type"] for edge in graph["edges"]}))
    names_by_node_key = {key: name for name, key in node_keys.items()}
    aliases = names | event_names | {
        node_id: names_by_node_key[key] for node_id, key in observed_nodes.items() if key in names_by_node_key
    }
    findings = _score_findings(labels["findings"], graph, aliases, diagnostics)
    nodes = score_predictions(expected_nodes.keys(), observed_nodes.values())
    edges = score_predictions(expected_edges.keys(), observed_edges)
    coverage = {"verified": covered, "denominator": len(observed_edges), "ratio": _ratio(covered, len(observed_edges))}
    return nodes, edges, coverage, findings


def _score_case(session, case, gold, rows, scenario) -> dict:
    labels = gold["cases"][case["id"]]
    diagnostics = []
    outcomes = labels.get("outcomes", {})
    batches, origins, duplicates, counts = _imports(session, case, outcomes, rows, diagnostics)
    duplicate_count = sum(status == "duplicate" for status in outcomes.values())
    _record_check(diagnostics, "correct replay links", duplicate_count, duplicates)
    event_count = _check_events(session, case, labels, gold, origins, diagnostics)
    sources, names = _verify_sources(session, batches, labels, origins, event_count, diagnostics)
    names[scenario.evidence_ref] = "scenario"
    graph = build_graph(session, list(batches), scenario)
    nodes, edges, coverage, findings = _score_graph(session, graph, labels, gold, names, origins, diagnostics)
    passed = (
        not diagnostics and nodes["precision"] == nodes["recall"] == edges["precision"] == edges["recall"] == 1
        and coverage["ratio"] == 1
    )
    return {
        "case_id": case["id"], "category": case["category"], "passed": passed,
        "entities": nodes, "relationships": edges, "findings": findings,
        "edge_evidence": coverage, "source_evidence": sources,
        "imports": counts, "duplicate_correct": duplicates, "duplicate_expected": duplicate_count,
        "diagnostics": diagnostics,
    }


def run_benchmark(url, dataset, gold, rows, lock) -> dict:
    scenario = read_scenario(REFERENCE_CASE / "scenario.json")
    results = []
    for case in dataset["cases"]:
        with _case_sessions(url) as sessions, sessions.begin() as session:
            results.append(_score_case(session, case, gold, rows, scenario))

    summary = {
        field: _metrics(**{key: sum(case[field][key] for case in results) for key in ("tp", "fp", "fn")})
        for field in ("entities", "relationships", "findings")
    }
    summary["findings"]["duplicates"] = sum(case["findings"]["duplicates"] for case in results)
    covered = sum(case["edge_evidence"]["verified"] for case in results)
    edges = sum(case["edge_evidence"]["denominator"] for case in results)
    complete = next(case for case in results if case["category"] == "positive")
    summary.update({
        "passed_cases": sum(case["passed"] for case in results),
        "total_cases": len(results),
        "edge_evidence": {"verified": covered, "denominator": edges, "ratio": _ratio(covered, edges)},
        "source_evidence": {key: sum(case["source_evidence"][key] for case in results)
                            for key in ("linked", "verified", "denominator", "failed")},
        "duplicate_correct": sum(case["duplicate_correct"] for case in results),
        "duplicate_expected": sum(case["duplicate_expected"] for case in results),
    })
    g3_passed = (
        all((summary[field]["precision"] or 0) >= .95 for field in ("entities", "relationships"))
        and complete["relationships"]["recall"] == 1
        and edges > 0 and covered == edges
        and all(case["entities"]["precision_denominator"] and case["relationships"]["precision_denominator"]
                for case in results)
    )
    return {
        "version": dataset["version"], "seed": dataset["seed"], "fixture_hashes": lock,
        "findings_fixture_sha256": gold["findings_sha256"],
        "passed": g3_passed and all(case["passed"] for case in results), "g3_passed": g3_passed,
        "summary": summary, "cases": results,
    }


def layered_benchmark(url):
    from sentinelflow.benchmark_hardening import DATASET as HARDENING, load_hardening_dataset, run_hardening_benchmark

    baseline = run_benchmark(url, *load_dataset())
    hardening = run_hardening_benchmark(url, *load_hardening_dataset())
    return {
        "scorer_version": "1.1.0",
        "code_sha": code_revision(),
        "migration_head": ScriptDirectory.from_config(Config(str(ROOT / "alembic.ini"))).get_current_head(),
        "dataset_locks": {version: sha256((path / "sha256.json").read_bytes()).hexdigest()
                          for version, path in (("0.1", DATASET), ("0.1.1", HARDENING))},
        "passed": baseline["passed"] and hardening["passed"],
        "passed_cases": baseline["summary"]["passed_cases"] + hardening["summary"]["passed_cases"],
        "total_cases": baseline["summary"]["total_cases"] + hardening["summary"]["total_cases"],
        "layers": {"0.1": baseline, "0.1.1": hardening},
    }


def _write_junit(report, path):
    root = ElementTree.Element("testsuites")
    for version, layer in report["layers"].items():
        tests = layer["cases"]
        suite = ElementTree.SubElement(root, "testsuite", {
            "name": f"sentinelflow.benchmark.{version}", "tests": str(len(tests)),
            "failures": str(sum(not case["passed"] for case in tests)),
        })
        for case in tests:
            item = ElementTree.SubElement(suite, "testcase", {"name": case["case_id"]})
            if not case["passed"]:
                ElementTree.SubElement(item, "failure").text = json.dumps(case["diagnostics"], sort_keys=True)
            ElementTree.SubElement(item, "system-out").text = json.dumps(case, sort_keys=True)
    ElementTree.ElementTree(root).write(path, encoding="utf-8", xml_declaration=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check-fixtures", action="store_true", help="Verify input hashes without connecting to PostgreSQL")
    parser.add_argument("--layered", action="store_true", help="Run both the frozen and hardening regression layers")
    parser.add_argument("--junit", type=Path, help="Write a per-case JUnit report with --layered")
    args = parser.parse_args()
    if args.junit and (not args.layered or args.check_fixtures):
        parser.error("--junit requires a layered database run")
    try:
        if args.layered:
            if args.check_fixtures:
                from sentinelflow.benchmark_hardening import load_hardening_dataset

                print(json.dumps({"0.1": load_dataset()[-1], "0.1.1": load_hardening_dataset()[-1]}, indent=2))
                return 0
            result = layered_benchmark(database_url())
            if args.junit:
                _write_junit(result, args.junit)
        else:
            dataset, gold, rows, lock = load_dataset()
            if args.check_fixtures:
                print(json.dumps(lock, indent=2))
                return 0
            result = run_benchmark(database_url(), dataset, gold, rows, lock)
    except (OSError, ValueError) as error:
        parser.exit(2, f"Benchmark error: {error}\n")
    except SQLAlchemyError as error:
        parser.exit(2, f"Benchmark PostgreSQL error ({type(error).__name__}). Check the database and schema permissions.\n")
    print(json.dumps(result, indent=2))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
