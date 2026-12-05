#!/usr/bin/env python3
"""Validate SentinelFlow JSON Schema contracts and positive/negative fixtures."""
from __future__ import annotations

import json
import sys
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker

ROOT = Path(__file__).resolve().parents[1]
SCHEMAS = {
    "canonical": ROOT / "schemas/v1/canonical-event.schema.json",
    "phishing": ROOT / "schemas/v1/phishing-simulation-event.schema.json",
}
FIXTURES = ROOT / "fixtures/contracts"


def load_json(path: Path):
    with path.open("r", encoding="utf-8") as stream:
        return json.load(stream)


def main() -> int:
    validators = {}
    for name, path in SCHEMAS.items():
        schema = load_json(path)
        Draft202012Validator.check_schema(schema)
        validators[name] = Draft202012Validator(schema, format_checker=FormatChecker())

    failures: list[str] = []
    checked = 0
    for folder, expected_valid in (("valid", True), ("invalid", False)):
        for path in sorted((FIXTURES / folder).glob("*.json")):
            checked += 1
            prefix = path.name.split("__", 1)[0]
            if prefix not in validators:
                failures.append(f"{path.relative_to(ROOT)}: unknown fixture prefix {prefix!r}")
                continue
            instance = load_json(path)
            errors = sorted(validators[prefix].iter_errors(instance), key=lambda e: list(e.path))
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

    print(f"Contract validation PASSED: {len(SCHEMAS)} schemas, {checked} fixtures.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
