#!/usr/bin/env python3
"""Validate SentinelFlow JSON Schema contracts and positive/negative fixtures."""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker

ROOT = Path(__file__).resolve().parents[1]
SCHEMAS = {
    "canonical": ROOT / "schemas/v1/canonical-event.schema.json",
    "phishing": ROOT / "schemas/v1/phishing-simulation-event.schema.json",
}
FIXTURES = ROOT / "fixtures/contracts"


def load_json(path: Path) -> Any:
    with path.open("r", encoding="utf-8") as stream:
        return json.load(stream)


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
    return 0


if __name__ == "__main__":
    sys.exit(main())
