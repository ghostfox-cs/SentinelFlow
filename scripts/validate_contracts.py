#!/usr/bin/env python3
"""Validate SentinelFlow JSON Schema contracts and positive/negative fixtures."""
from __future__ import annotations

import json
import sys
from hashlib import sha256
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker, ValidationError

ROOT = Path(__file__).resolve().parents[1]
SCHEMAS = {
    "canonical": ROOT / "schemas/v1/canonical-event.schema.json",
    "evidence": ROOT / "schemas/v1/evidence-manifest.schema.json",
    "snapshot": ROOT / "schemas/v1/investigation-snapshot.schema.json",
    "source": ROOT / "schemas/v1/source-identity.schema.json",
    "phishing": ROOT / "schemas/v1/phishing-simulation-event.schema.json",
    "hypothesis": ROOT / "schemas/v1/investigation-hypothesis.schema.json",
    "claim": ROOT / "schemas/v1/investigation-claim.schema.json",
    "sufficiency": ROOT / "schemas/v1/sufficiency-decision.schema.json",
    "package": ROOT / "schemas/v1/investigation-package.schema.json",
}
FIXTURES = ROOT / "fixtures/contracts"
REFERENCE_CASE = FIXTURES / "cases/awareness-001"


def load_json(path: Path) -> Any:
    with path.open("r", encoding="utf-8") as stream:
        return json.load(stream)


def load_jsonl(path: Path) -> list[tuple[bytes, dict]]:
    rows = []
    with path.open("rb") as stream:
        for number, line in enumerate(stream, start=1):
            raw = line[:-2] if line.endswith(b"\r\n") else line.removesuffix(b"\n")
            try:
                record = json.loads(raw.decode("utf-8"))
                if not isinstance(record, dict):
                    raise ValueError("expected a JSON object")
            except ValueError as error:
                raise ValueError(f"{path.name}:{number}: {error}") from error
            rows.append((raw, record))
    return rows


def validate_reference_case(validators: dict) -> tuple[int, int, int]:
    case_id = REFERENCE_CASE.name
    scenario = load_json(REFERENCE_CASE / "scenario.json")
    expected = load_json(REFERENCE_CASE / "expected.json")
    if (scenario["case_id"], scenario["fixture_version"]) != (
        expected["case_id"], expected["fixture_version"]
    ) or scenario["case_id"] != case_id:
        raise ValueError("Scenario and expected labels must share a case ID and fixture version")

    sources = {}
    psl_event_types = {
        "email.submitted": "email.submitted",
        "link.accessed": "email.link_accessed",
        "recipient.reported": "email.reported",
    }
    wazuh_event_types = {"1": "process.created", "3": "network.connection"}
    for filename in ("psl.jsonl", "wazuh.jsonl"):
        for number, (raw, record) in enumerate(load_jsonl(REFERENCE_CASE / filename), start=1):
            ref = f"{filename}:{number}"
            if filename == "psl.jsonl":
                validators["phishing"].validate(record)
                source_id = record["event_id"]
                occurred = record["occurred_at"]
                source_type = "phishing_simulation_lab"
                scope = record["source"]["source_instance_id"]
                event_type = psl_event_types[record["event_type"]]
            else:
                source_id = record["id"]
                win = record["data"]["win"]
                occurred = win["eventdata"]["utcTime"].replace(" ", "T", 1) + "Z"
                source_type = "wazuh"
                scope = record["manager"]["name"]
                event_type = wazuh_event_types[win["system"]["eventID"]]
            sources[ref] = (raw, source_id, occurred, source_type, scope, event_type)

    matched = set()
    event_ids = set()
    storage_prefix = f"fixture://{case_id}/"
    for _, event in load_jsonl(REFERENCE_CASE / "canonical.jsonl"):
        validators["canonical"].validate(event)
        raw_ref = event["raw_event"]
        storage_ref = raw_ref["storage_ref"]
        ref = storage_ref.removeprefix(storage_prefix)
        if not storage_ref.startswith(storage_prefix) or ref not in sources or ref in matched:
            raise ValueError(f"Canonical event references a missing or already matched source row: {ref}")
        if event["event_id"] in event_ids:
            raise ValueError(f"Duplicate canonical event ID for {ref}")
        event_ids.add(event["event_id"])
        raw, source_id, occurred, source_type, scope, event_type = sources[ref]
        canonical_source = event["source"]
        observed = (
            canonical_source["source_event_id"],
            canonical_source["source_type"],
            canonical_source["source_instance_id"],
            event["time"]["event_time"],
            event["event_type"],
        )
        if observed != (source_id, source_type, scope, occurred, event_type):
            raise ValueError(f"Canonical identity, event type, or occurrence mismatch for {ref}")
        if raw_ref["payload_sha256"] != sha256(raw).hexdigest() or ref not in event["evidence_refs"]:
            raise ValueError(f"Canonical hash or evidence reference mismatch for {ref}")
        matched.add(ref)
    if not sources or matched != sources.keys():
        raise ValueError("Every source row must have one canonical expectation")

    evidence_refs = sources.keys() | {"scenario.json"}
    entities = {entity["id"] for entity in expected["entities"]}
    if not entities or len(entities) != len(expected["entities"]):
        raise ValueError("Expected entity IDs must be present and unique")
    supported = set()
    for relationship in expected["relationships"]:
        edge = (relationship["from"], relationship["type"], relationship["to"])
        if edge[0] not in entities or edge[2] not in entities or edge in supported:
            raise ValueError(f"Missing entity or duplicate relationship for {edge}")
        if relationship["basis"] == "derived" and not relationship.get("method"):
            raise ValueError(f"Derived relationship requires a method: {edge}")
        supported.add(edge)

    for label in expected["entities"] + expected["relationships"]:
        refs = label["evidence_refs"]
        if not refs or not set(refs) <= evidence_refs:
            raise ValueError(f"Invalid evidence references: {refs}")
    for relationship in expected["unsupported_relationships"]:
        edge = (relationship["from"], relationship["type"], relationship["to"])
        if edge in supported:
            raise ValueError(f"Relationship is both supported and unsupported: {edge}")

    return len(matched), len(entities), len(supported)


def main() -> int:
    validators = {}
    for name, path in SCHEMAS.items():
        if not path.is_file():
            print(f"Contract validation FAILED: missing schema {path.relative_to(ROOT)}")
            return 1
        schema = load_json(path)
        Draft202012Validator.check_schema(schema)
        validators[name] = Draft202012Validator(schema, format_checker=FormatChecker())

    failures: list[str] = []
    checked = 0
    for folder, expected_valid in (("valid", True), ("invalid", False)):
        fixture_dir = FIXTURES / folder
        if not fixture_dir.is_dir():
            failures.append(f"missing fixture directory: {fixture_dir.relative_to(ROOT)}")
            continue
        fixture_paths = sorted(fixture_dir.glob("*.json"))
        if not fixture_paths:
            failures.append(f"no fixtures found in {fixture_dir.relative_to(ROOT)}")
            continue
        for path in fixture_paths:
            checked += 1
            prefix = path.name.split("__", 1)[0]
            if prefix not in validators:
                failures.append(f"{path.relative_to(ROOT)}: unknown fixture prefix {prefix!r}")
                continue
            try:
                instance = load_json(path)
            except (json.JSONDecodeError, UnicodeDecodeError) as exc:
                failures.append(f"{path.relative_to(ROOT)}: invalid JSON: {exc}")
                continue
            errors = sorted(
                validators[prefix].iter_errors(instance),
                key=lambda error: tuple(str(part) for part in error.path),
            )
            passed = not errors
            if passed != expected_valid:
                detail = "; ".join(
                    f"{'/'.join(map(str, error.path)) or '<root>'}: {error.message}"
                    for error in errors[:5]
                )
                failures.append(
                    f"{path.relative_to(ROOT)}: expected "
                    f"{'valid' if expected_valid else 'invalid'}, "
                    f"got {'valid' if passed else 'invalid'}"
                    + (f" ({detail})" if detail else "")
                )

    try:
        canonical_count, entity_count, relationship_count = validate_reference_case(validators)
    except (OSError, KeyError, TypeError, ValueError, ValidationError) as error:
        failures.append(f"{REFERENCE_CASE.relative_to(ROOT)}: {error}")

    if failures:
        print("Contract validation FAILED")
        for failure in failures:
            print(f"- {failure}")
        return 1

    valid_count = len(list((FIXTURES / "valid").glob("*.json")))
    invalid_count = len(list((FIXTURES / "invalid").glob("*.json")))
    print(
        f"Contract validation PASSED: {len(SCHEMAS)} schemas, {checked} fixtures "
        f"({valid_count} valid, {invalid_count} invalid)."
    )
    print(
        f"Reference case PASSED: {canonical_count} canonical expectations, "
        f"{entity_count} labeled entities, {relationship_count} supported relationships."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
