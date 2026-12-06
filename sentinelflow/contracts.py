import json
from functools import cache
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker

ROOT = Path(__file__).resolve().parents[1]
SCHEMAS = {
    "canonical": ROOT / "schemas/v1/canonical-event.schema.json",
    "phishing": ROOT / "schemas/v1/phishing-simulation-event.schema.json",
    "hypothesis": ROOT / "schemas/v1/investigation-hypothesis.schema.json",
    "claim": ROOT / "schemas/v1/investigation-claim.schema.json",
    "sufficiency": ROOT / "schemas/v1/sufficiency-decision.schema.json",
    "snapshot": ROOT / "schemas/v1/investigation-snapshot.schema.json",
    "package": ROOT / "schemas/v1/investigation-package.schema.json",
}


class ContractError(ValueError):
    """A source or canonical event failed its versioned contract."""


@cache
def validator(name: str) -> Draft202012Validator:
    schema = json.loads(SCHEMAS[name].read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema, format_checker=FormatChecker())


def validate_event(name: str, event: object) -> None:
    error = next(validator(name).iter_errors(event), None)
    if error is not None:
        # Paths exposed in manifests use contract-defined field names only.
        fields = [part for part in error.path][:2]
        if fields and fields[0] in {"extensions", "attributes"}:
            fields = fields[:1]
        path = "/" + "/".join(map(str, fields))
        required = ""
        if error.validator == "required":
            missing = [key for key in error.validator_value if key not in error.instance]
            required = f" (missing {', '.join(missing)})"
        raise ContractError(f"{name} contract at {path}: {error.validator}{required}")
