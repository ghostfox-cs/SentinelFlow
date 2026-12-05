# Evidence and Provenance Contract

## Raw Event
An immutable captured source representation retained separately from normalized data. Metadata includes source identity, source event ID, source event ID quality, collection time, media type, encoding, storage reference, and SHA-256 of captured bytes.

## Canonical Event
A normalized, versioned representation retaining a reference to the raw event. It never replaces or mutates the raw payload. SentinelFlow generates the canonical `event_id`; `source.source_event_id` preserves the producer's identifier or a deterministic collector-generated identifier with explicit quality.

## Evidence Record
An observation or artifact used to support, contradict, or contextualize a claim or graph relationship. It should include Evidence ID, source ID/event ID, source event ID quality, raw reference and digest, collection method/time, event time/quality, integrity result/time, audit metadata, and sensitivity/retention classification.

## Graph Edge
Every edge carries edge ID, source/target node IDs, relation type and basis, evidence IDs or derivation record, creation time, optional validity interval, verification status, and audit metadata.

## Relationship basis

| Basis | Meaning | Minimum requirement |
|---|---|---|
| `direct_observation` | Source explicitly recorded the relationship/action | Evidence containing the source observation |
| `derived` | Computed from multiple observations or documented deterministic rule | Method/version and all input evidence IDs |
| `temporal_association` | Only time-window proximity is known | Explicit window and source references; never imply causality |

Temporal proximity, shared IP, username, or display name do not independently prove identity or causality. A temporal association must not be silently upgraded to a causal assertion.

## Verification status
- `supported`
- `contradicted`
- `unknown`
- `not_assessed`

These are categorical states, not probabilities. Do not expose an LLM's self-reported confidence as a calibrated probability. Any future score needs a documented calibration method, evaluation population, and limitations.

## Integrity semantics
SHA-256 detects whether captured bytes changed after collection, assuming the digest and storage controls are protected. It does not prove source system integrity, event truthfulness, timestamp correctness, pre-collection completeness, or collector trustworthiness. Access controls, append-only/versioned storage, audit logs, time synchronization, source authentication, and chain-of-custody are separate controls.

## Missing telemetry
Missing records may result from disabled logging, collection failure, retention expiry, filtering, clock issues, or absent sensor coverage. Treat this as a coverage gap, not proof an action did not occur. Negative findings need explicit search scope, data source, time window, and coverage assessment.

## PSL interaction semantics
A link access event means the tracking endpoint received a request; it does not prove a human clicked. Gateways, endpoint products, preview services, and crawlers may prefetch URLs. Use conservative access classifications. Events contain only opaque tracking-token identifiers, never raw token material.
