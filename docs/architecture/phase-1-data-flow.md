# Phase 1 Data Flow

```text
Phishing Simulation Lab ─┐
                         ├─> Source Connectors ─> Raw Event Store
Wazuh (including Sysmon) ┘                         |
                                                   v
                                           Source Validation
                                                   |
                                                   v
                                          Event Normalization
                                                   |
                                                   v
                                           Canonical Events
                                                   |
                                                   v
                                           Entity Resolution
                                                   |
                                                   v
                                       Evidence Registry / Graph
                                                   |
                                                   v
                                           Evidence Explorer API
```

## Contract boundaries

| Boundary | Contract |
|---|---|
| PSL producer → PSL connector | Phishing Simulation Event v1.0.0 |
| Wazuh producer → Wazuh connector | [Offline Wazuh Sysmon source profile](../contracts/offline-source-import.md) |
| Connector → raw store | Raw event envelope and source identity |
| Normalizer → core services | Canonical Event v1.0.0 |
| Evidence graph → API | Evidence/provenance model contract |

## Task 04 staging

The local CLI routes Wazuh and PSL JSONL to source-specific validation. A successful batch commits accepted source objects and a per-line outcome manifest to PostgreSQL. The manifest preserves the input filename, physical line and native identifiers. Source normalization and evidence capture are later steps in the flow above.

## Timestamp semantics

- `event_time` / PSL `occurred_at`: best available event occurrence time.
- `event_time_quality`: `source_reported`, `collector_observed`, `derived`, or `unknown`.
- `collected_at`: time the connector received/retrieved the source record.
- `normalized_at`: time the canonical representation was produced.
- PSL `emitted_at`: time PSL serialized/emitted its event.

Use RFC 3339 date-time values with explicit offsets; UTC `Z` is preferred. Canonical `event_time` must be null if and only if `event_time_quality` is `unknown`. Never silently replace a missing source occurrence time with collection time.

## Raw payload

Retain raw payload separately. Calculate `payload_sha256` over exact captured bytes before parsing/normalization. Preserve media type and encoding. A digest supports post-capture integrity checking, not source authentication or truthfulness.

## Relationship rules

- Direct relationship requires an explicit source observation or equivalent strong evidence.
- Derived relationship records method/version and all input evidence IDs.
- Temporal association records time proximity only and must not imply causality.
- Unsupported relationships remain absent or unknown.

## Failure handling

Invalid source events are quarantined while raw bytes remain retained. Partial normalization is explicit and includes warnings. Duplicate ingestion is idempotent using source and source-event identity plus connector-specific rules. Missing/delayed telemetry is reflected in source health/coverage, not converted into a negative event assertion.
