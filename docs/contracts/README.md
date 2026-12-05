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

## Runtime use

The Phase 1 lab and PSL connector use the frozen PSL contract. The offline Wazuh profile stages native alert objects for later normalization. See the [local deployment guide](../../README.md#windows-本地部署) and the [offline source profiles](offline-source-import.md).
