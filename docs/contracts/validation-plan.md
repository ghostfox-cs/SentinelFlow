# Contract Validation Plan

## Validation layers

1. JSON syntax and JSON Schema Draft 2020-12 meta-schema validation.
2. Format-aware validation for date-time and UUID.
3. Positive fixture validation.
4. Negative fixture rejection.
5. Semantic checks for timestamp consistency, source identity, data minimization, delivery status, and interaction classification.
6. Connector integration tests verifying no loss of source IDs, raw references, or timestamp semantics. These integration tests are implemented with their respective connectors, not claimed as complete by this contract milestone.

## Fixture naming

- `canonical__*.json` → `canonical-event.schema.json`
- `phishing__*.json` → `phishing-simulation-event.schema.json`

Unknown prefixes, missing fixture directories, or empty fixture sets fail validation.

The [Task 02 reference case](../../fixtures/contracts/cases/awareness-001/README.md) adds linked PSL and Wazuh source rows, Canonical Event expectations, and manual evidence labels. The validator checks raw line hashes, event identity, and annotation references.

## Current fixture coverage

Positive (7):
- Canonical process event with raw provenance.
- Canonical event with unknown occurrence time represented as null.
- Canonical normalized PSL link-access event with source-event provenance.
- PSL SMTP acceptance event.
- PSL link access classified as unknown.
- PSL email submission with pending delivery status.
- PSL human-confirmed interaction with explicit user confirmation.

Negative (13):
- Canonical event missing source event identity.
- Canonical event with an invalid source-event-ID quality.
- Malformed canonical timestamp.
- Null timestamp with a known quality.
- Unknown timestamp quality with a non-null timestamp.
- Nested secret-like key in canonical attributes.
- Top-level secret-like key in canonical attributes.
- Secret-like key in PSL extension data.
- PSL link access missing interaction metadata.
- Unknown interaction classification with a contradictory method.
- Human-confirmed interaction without explicit user confirmation.
- Accepted SMTP status with a rejection response code.
- Non-pseudonymous recipient identifier formatted as an email address.

## Acceptance targets

- 100% of positive fixtures pass.
- 100% of negative fixtures are rejected.
- Both schemas pass Draft 2020-12 meta-schema validation.
- Date-time and UUID formats are checked with an explicit format checker.
- CI executes the same validation script.
- Every normalized event retains source identity and a raw-event reference.
- Every graph edge references evidence or documented derivation.
- No temporal-only association is represented as causal.

Schema validation proves structural conformance only. It does not prove source truth, human click intent, causality, or model calibration.
