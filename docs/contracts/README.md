# SentinelFlow Data Contracts

## Frozen Phase 1 baseline

The v1.0.0 contracts are the reviewed implementation baseline for Phase 1. Do not edit their semantics in place. Breaking changes require a new major version; backward-compatible additions follow the versioning policy.

## Contract files

- `schemas/v1/canonical-event.schema.json` — normalized event envelope consumed by core modules.
- `schemas/v1/phishing-simulation-event.schema.json` — source event envelope emitted by PSL.
- `docs/contracts/evidence-provenance.md` — evidence, relationship, and integrity semantics.
- `docs/contracts/psl-to-canonical-mapping.md` — PSL-to-canonical event mapping.
- `docs/contracts/versioning-policy.md` — schema evolution and compatibility.
- `docs/contracts/validation-plan.md` — executable validation and acceptance plan.
- `docs/contracts/contract-review.md` — review findings and validation record.

No connector, database model, or API may invent a competing event shape. Implementations must map to these contracts or propose a reviewed versioned change.

## Validation

```bash
python -m pip install -r requirements-contracts.txt
python scripts/validate_contracts.py
```

The validator checks Draft 2020-12 schema syntax, date-time/UUID formats, positive fixtures, and expected rejection of negative fixtures. GitHub Actions runs the same validator on relevant pushes and pull requests.

## Implementation gate

Application implementation may begin only after the project owner confirms this baseline. Until then, the repository contains contracts, fixtures, documentation, and validation infrastructure only.
