# Phase 1 architecture

SentinelFlow Phase 1 builds the cross-layer evidence foundation. The first case combines an offline awareness exercise with synthetic endpoint telemetry. Phase 1 uses a modular monolith with FastAPI, SQLAlchemy, Alembic and PostgreSQL. Pydantic handles application validation, JSON Schema Draft 2020-12 defines the shared contracts, and Docker Compose runs the local stack.

## Data flow and implementation status

| Step | Status | Responsibility |
|---|---|---|
| Offline simulation | Task 03 implemented | A loopback lab creates an activity, records inbox and training actions for a fixed synthetic recipient, and replays two synthetic endpoint observations. Each activity has separate PSL and terminal JSONL exports. |
| Source validation and staging | Task 04 implemented | Local Wazuh/Sysmon and PSL connectors validate source objects and stage accepted JSON in PostgreSQL with per-line import outcomes. |
| Canonical normalization | Task 05 implemented | Normalize source observations to Canonical Event v1.0.0, retain native identity and UTC occurrence time, and record duplicates and identity conflicts. |
| Raw evidence verification | Task 06 implemented | Resolve each canonical event to captured bytes, verify recorded digests against storage or a supplied file, and retain verification reports. |
| Entity resolution | Task 07 implemented | Resolve scoped email, account, URL, host, process and network observations from selected batches. Surface ambiguous identity signals for review. |
| Evidence graph | Task 08 implemented | Build and persist case graph snapshots, supported edges, evidence links and coverage gaps. |
| Evidence Explorer API | Task 09 implemented | Read case snapshots, timelines, graph relationships and evidence through the local investigation API. |

An import commits its canonical events and per-line outcomes together. The event envelope refers to the originating row, which retains the input filename, physical line, native identifiers and captured source bytes. Exact-byte verification and provenance requirements are defined in the [data contracts](data-contracts.md). Source health should surface missing or delayed telemetry as a coverage gap.

## Contract-first decision

ADR-0001 was accepted on 2026-12-05. PSL and Wazuh/Sysmon use different identities, timestamps and payload structures. The project freezes reviewed producer and canonical schemas before implementing connectors, so each connector can map explicitly to shared contracts. Normalized records reference retained source material. Graph relationships carry evidence or a documented derivation. Any change to frozen contract semantics requires a major version.

## Trust boundaries

- Treat logs, email content, URLs, command lines and enrichment data as untrusted input. Telemetry stays data throughout processing.
- Enforce permissions through deterministic application controls. Keep secrets out of schemas, fixtures, logs and Git.
- Limit PSL to local or explicitly approved awareness exercises. The in-app inbox uses pseudonymous identifiers and the `authorized_test_sink` environment. Training-page access is recorded with an unknown classification.

The Phase 1 scope ends at queryable evidence. The hypothesis engine, adaptive collection, multi-agent orchestration, model training, automated response, full SOC dashboard and broad SIEM coverage are outside this phase.
