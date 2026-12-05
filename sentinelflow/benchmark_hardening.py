"""Replay the isolated evidence, snapshot and identity regression benchmark."""

import json
from hashlib import sha256
from uuid import UUID

from sqlalchemy import func, select, text, update

from sentinelflow.connectors import RejectedRow
from sentinelflow.contracts import ROOT
from sentinelflow.evidence import EvidenceIntegrityError, change_evidence, export_evidence_ref, inspect_evidence
from sentinelflow.graph import build_graph, export_snapshot
from sentinelflow.ingestion import stage_import
from sentinelflow.investigation import evidence_detail, evidence_raw
from sentinelflow.models import CanonicalEvent, EvidenceRecord, SnapshotTimeline, SourceImportRow
from sentinelflow.source_registry import administer_source, register_source

DATASET = ROOT / "fixtures/benchmark/v0.1.1"
FIXTURE_NAMES = ("cases.json", "expected.json", "original.jsonl", "conflict.jsonl", "supplement.jsonl")
OPERATOR = {"actor": "benchmark", "reason": "Approved isolated synthetic regression fixture"}


def fixture_lock():
    dataset = json.loads((DATASET / "cases.json").read_bytes())
    return {
        "version": dataset["version"], "seed": dataset["seed"],
        "files": {(DATASET / name).relative_to(ROOT).as_posix(): sha256((DATASET / name).read_bytes()).hexdigest()
                  for name in FIXTURE_NAMES},
    }


def load_hardening_dataset():
    definitions = json.loads((DATASET / "cases.json").read_bytes())
    expected = json.loads((DATASET / "expected.json").read_bytes())
    lock = fixture_lock()
    if lock != json.loads((DATASET / "sha256.json").read_bytes()):
        raise ValueError("Benchmark v0.1.1 fixture SHA-256 manifest mismatch")
    if (definitions["version"] != expected["version"]
            or len(definitions["cases"]) != len(expected["cases"])
            or {case["id"] for case in definitions["cases"]} != expected["cases"].keys()
            or {case["operation"] for case in definitions["cases"]} != CHECKS.keys()):
        raise ValueError("Benchmark v0.1.1 inputs and independent labels disagree")
    return definitions, expected["cases"], lock


def _import(session, filename, instance=None, scope=None):
    if filename not in FIXTURE_NAMES or not filename.endswith(".jsonl"):
        raise ValueError("Unknown benchmark source fixture")
    data = (DATASET / filename).read_bytes()
    batch = stage_import(session, "wazuh", data.splitlines(keepends=True), filename,
                         instance_id=instance, scope=scope, allow_local=instance is None)
    return UUID(batch["batch_id"])


def _count(session, model):
    return session.scalar(select(func.count()).select_from(model))


def _export_diagnostic(export, *args):
    try:
        result = export(*args)
    except (EvidenceIntegrityError, RejectedRow) as error:
        return getattr(error, "code", str(error)), True
    return None, result is None


def _conflict(session, original, conflict):
    first, second = _import(session, original), _import(session, conflict)
    accepted, _ = inspect_evidence(session, f"{first}:1")
    rejected, _ = inspect_evidence(session, f"{second}:1")
    return {
        "canonical_events": _count(session, CanonicalEvent),
        "catalog_entries": _count(session, EvidenceRecord),
        "verified_originals": sum(item["integrity"] == "verified" for item in (accepted, rejected)),
        "conflict_links_to_first": rejected["conflicts_with_ref"] == accepted["evidence_ref"],
        "dispositions": [accepted["disposition"], rejected["disposition"]],
    }


def _alter_bytes(session, original):
    batch = _import(session, original)
    ref = f"{batch}:1"
    session.get(SourceImportRow, (batch, 1)).raw_bytes = b"altered synthetic fixture"
    session.flush()
    reason, blocked = _export_diagnostic(export_evidence_ref, session, ref)
    return {"verification_code": reason, "raw_export_blocked": blocked}


def _alter_manifest(session, original):
    batch = _import(session, original)
    ref = f"{batch}:1"
    entry = session.get(EvidenceRecord, ref)
    entry.manifest = {**entry.manifest, "origin": {**entry.manifest["origin"], "input_name": "altered"}}
    session.flush()
    reason, blocked = _export_diagnostic(export_evidence_ref, session, ref)
    raw = session.get(SourceImportRow, (batch, 1)).raw_bytes
    return {"verification_code": reason, "raw_export_blocked": blocked,
            "byte_mismatches": int(sha256(raw).hexdigest() != entry.manifest["byte_sha256"])}


def _alter_snapshot(session, original):
    graph = build_graph(session, [_import(session, original)])
    snapshot_id = UUID(graph["snapshot_id"])
    session.execute(text("ALTER TABLE snapshot_timeline DISABLE TRIGGER guard_published_component"))
    session.execute(update(SnapshotTimeline).where(SnapshotTimeline.snapshot_id == snapshot_id,
                                                    SnapshotTimeline.position == 0).values(details={}))
    session.execute(text("ALTER TABLE snapshot_timeline ENABLE TRIGGER guard_published_component"))
    reason, blocked = _export_diagnostic(export_snapshot, session, snapshot_id)
    return {"verification_code": reason, "snapshot_export_blocked": blocked}


def _rebuild(session, original, supplement):
    batch = _import(session, original)
    initial = build_graph(session, [batch])
    snapshot_id = UUID(initial["snapshot_id"])
    prior = export_snapshot(session, snapshot_id)
    extra = _import(session, supplement)
    rebuilt = build_graph(session, [batch, extra], supersedes_snapshot_id=snapshot_id)
    current = export_snapshot(session, snapshot_id)
    return {
        "old_sha_unchanged": prior["snapshot"]["snapshot_sha256"] == current["snapshot"]["snapshot_sha256"],
        "old_order_unchanged": prior["timeline"] == current["timeline"],
        "new_id": initial["snapshot_id"] != rebuilt["snapshot_id"],
        "linked": rebuilt["supersedes_snapshot_id"] == initial["snapshot_id"],
        "old_events": len(current["timeline"]),
        "new_events": len(export_snapshot(session, UUID(rebuilt["snapshot_id"]))["timeline"]),
    }


def _registered(session, scope, name):
    return UUID(register_source(session, "wazuh", scope, name, name, **OPERATOR)["instance_id"])


def _separate_instances(session, original):
    manager = json.loads((DATASET / original).read_bytes())["manager"]["name"]
    left = _import(session, original, _registered(session, "bench-left", manager), "bench-left")
    right = _import(session, original, _registered(session, "bench-right", manager), "bench-right")
    graph = build_graph(session, [left, right])
    nodes = {node["entity_id"]: node for node in graph["nodes"]}
    return {
        "unique_events": len(set(graph["input_manifest"]["selected_event_ids"])),
        "unique_evidence": len({item["evidence_ref"] for item in graph["input_manifest"]["evidence_index"]}),
        "unique_scoped_hosts": len({node["identity_scope"] for node in nodes.values() if node["entity_type"] == "host"}),
        "cross_instance_edges": sum(nodes[edge["from"]]["scope"]["source_instance_id"] !=
                                    nodes[edge["to"]]["scope"]["source_instance_id"] for edge in graph["edges"]),
    }


def _alias_collision(session, original):
    manager = json.loads((DATASET / original).read_bytes())["manager"]["name"]
    first = _registered(session, "bench-shared", manager)
    second = _registered(session, "bench-shared", "different-manager")
    try:
        administer_source(session, second, "alias", producer=manager, producer_instance=manager, **OPERATOR)
    except RejectedRow as error:
        reason = error.code
    else:
        reason = None
    wrong = _import(session, original, second, "bench-shared")
    _import(session, original, first, "bench-shared")
    return {
        "verification_code": reason,
        "incorrect_merges": int(session.get(SourceImportRow, (wrong, 1)).status != "rejected"),
    }


def _purge(session, original):
    batch = _import(session, original)
    graph = build_graph(session, [batch])
    snapshot_id, ref = UUID(graph["snapshot_id"]), f"{batch}:1"
    prior = export_snapshot(session, snapshot_id)
    change_evidence(session, ref, "purge", **OPERATOR)
    detail = evidence_detail(snapshot_id, ref, session)
    return {"graph_preserved": export_snapshot(session, snapshot_id) == prior,
            "availability": detail["catalog"]["availability"],
            "raw_status": evidence_raw(snapshot_id, ref, session).status_code}


CHECKS = {
    "conflict": _conflict, "alter_bytes": _alter_bytes, "alter_manifest": _alter_manifest,
    "alter_snapshot": _alter_snapshot, "rebuild": _rebuild, "separate_instances": _separate_instances,
    "alias_collision": _alias_collision, "purge": _purge,
}


def run_hardening_benchmark(url, definitions, gold, lock):
    from sentinelflow.benchmark import _case_sessions, _metrics, score_predictions

    results = []
    for case in definitions["cases"]:
        expected = gold[case["id"]]
        with _case_sessions(url) as sessions, sessions.begin() as session:
            actual = CHECKS[case["operation"]](session, *case["inputs"])
        metrics = score_predictions(
            [(key, json.dumps(value, sort_keys=True)) for key, value in expected.items()],
            [(key, json.dumps(value, sort_keys=True)) for key, value in actual.items()],
        )
        diagnostics = [{"check": name, "expected": expected.get(name), "actual": actual.get(name)}
                       for name in sorted(expected.keys() | actual.keys())
                       if name not in expected or name not in actual
                       or json.dumps(expected[name], sort_keys=True) != json.dumps(actual[name], sort_keys=True)]
        results.append({"case_id": case["id"], "passed": not diagnostics, "metrics": metrics,
                        "observations": actual, "diagnostics": diagnostics})
    return {
        **{key: definitions[key] for key in ("version", "seed")}, "fixture_hashes": lock,
        "passed": all(case["passed"] for case in results), "cases": results,
        "summary": {
            "passed_cases": sum(case["passed"] for case in results), "total_cases": len(results),
            "checks": _metrics(**{key: sum(case["metrics"][key] for case in results) for key in ("tp", "fp", "fn")}),
        },
    }
