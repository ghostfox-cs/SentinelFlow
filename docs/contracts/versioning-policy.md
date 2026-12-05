# Schema Versioning and Compatibility Policy

Use Semantic Versioning MAJOR.MINOR.PATCH. Event schema_version identifies the exact producer/normalizer contract. Files live under a major-version directory such as schemas/v1/.

## Change rules
- PATCH: documentation/clarification with no validation or semantic change.
- MINOR: backward-compatible optional additions; must not invalidate previously valid events.
- MAJOR: removal/rename, type or semantic change, newly required field, narrowed values that reject valid events, or changed identity/time/provenance semantics.

New enum values require consumer compatibility review. If strict consumers reject them or semantics change, use a major version or reviewed extension.

## Compatibility
Producers declare a schema version. Consumers validate known versions and never silently reinterpret unknown versions. Source-specific unknown fields remain in retained raw payloads. Extensions are namespaced and documented. Connectors cannot relabel events merely to pass validation. Major-version migrations are explicit and testable.

## Deprecation
Document replacement, overlap period, affected producers/consumers, and migration path before removal. Never change the meaning of a released schema in place.

## Change workflow
Proposal → schema/docs update → valid/invalid fixtures → validation and compatibility review → maintainer approval → merge and effective version record.
