# SentinelFlow Data Contracts

## Contract files
- schemas/v1/canonical-event.schema.json — normalized event envelope consumed by core modules.
- schemas/v1/phishing-simulation-event.schema.json — source event envelope emitted by PSL.
- docs/contracts/evidence-provenance.md — evidence, relationship, and integrity semantics.
- docs/contracts/versioning-policy.md — schema evolution and compatibility.
- docs/contracts/validation-plan.md — executable validation and acceptance plan.

No connector, database model, or API may invent a competing event shape. Implementations must map to these contracts or propose a reviewed versioned change.

## Validation
Install requirements-contracts.txt and run:
```bash
python -m pip install -r requirements-contracts.txt
python scripts/validate_contracts.py
```

The validator checks schema syntax, format-aware validation, and all fixtures. Valid fixtures must pass; invalid fixtures must fail.

## Review status
The v1.0.0 schemas are review candidates, not frozen until maintainers approve and merge the contract review.
