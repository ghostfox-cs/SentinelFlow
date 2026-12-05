# Contract Validation Plan

## Layers
1. JSON syntax and JSON Schema Draft 2020-12 meta-schema validation.
2. Format-aware validation for date-time and UUID.
3. Positive fixture validation.
4. Negative fixture rejection.
5. Semantic review of timestamp, source identity, minimization, provenance, and relationship semantics.
6. Connector integration tests verifying no loss of source IDs, raw references, or timestamp semantics.

## Fixture naming
- canonical__*.json → canonical-event.schema.json
- phishing__*.json → phishing-simulation-event.schema.json
Unknown prefixes are harness errors.

## Initial coverage
Positive: canonical process event with raw provenance; PSL SMTP accepted event; PSL link access classified unknown.
Negative: canonical missing source event identity; malformed timestamp; PSL event with prohibited credential field; PSL link access missing interaction metadata.

## Phase 1 targets (not achieved results)
- 100% valid fixtures pass.
- 100% invalid fixtures rejected.
- Every normalized event retains source identity and raw-event reference.
- Every graph edge references evidence or documented derivation.
- Entity and relationship matching report Precision, Recall, and F1 on labeled data.
- No temporal-only association is represented as causal.

Schema validation proves structure only. It does not prove source truth, human click intent, causality, or model calibration.
