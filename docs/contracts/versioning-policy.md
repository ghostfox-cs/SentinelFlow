# Schema Versioning and Compatibility Policy

Use Semantic Versioning MAJOR.MINOR.PATCH. Event `schema_version` identifies the exact producer/normalizer contract. Schema files live under a major-version directory such as `schemas/v1/`.

## Change rules

- PATCH: documentation/clarification with no validation or semantic change.
- MINOR: backward-compatible optional additions; must not invalidate previously valid events.
- MAJOR: removal/rename, type or semantic change, newly required field, narrowed values that reject previously valid events, or changed identity/time/provenance semantics.

New enum values require consumer compatibility review. If strict consumers reject them or their meaning changes, use a major version or reviewed extension.

## Compatibility

- Producers declare a schema version.
- Consumers validate against a known version and never silently reinterpret unknown versions.
- Unknown source-specific fields remain available in the retained raw payload.
- Flexible `attributes` and `extensions` use lowercase key names and recursively reject common password, secret, credential, authorization, cookie, token, signed-URL, private-key, MFA, and OTP key names. This is a guardrail, not a substitute for application-level data minimization, secret scanning, or redaction.
- Connectors cannot relabel events merely to make them pass validation.
- Major-version migrations are explicit, versioned, and testable.

## Deprecation

Document replacement, overlap period, affected producers/consumers, and migration path before removal. Never change the meaning of a released schema in place.

## Frozen baseline

Canonical Event v1.0.0 and PSL Event v1.0.0 are frozen as the Phase 1 implementation baseline. Any discovered requirement that changes their meaning must be proposed as a new major version rather than patched into v1.0.0.
