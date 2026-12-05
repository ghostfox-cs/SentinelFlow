# SentinelFlow Phase 1 Architecture

## Purpose
Build the Cross-Layer Evidence Foundation for SentinelFlow, an Evidence-Driven Autonomous Security Investigation Platform. The initial scenario is a controlled phishing-to-endpoint simulation. Phase 1 delivers ingestion, normalization, entity references, evidence provenance, and a queryable evidence graph. It does not implement autonomous investigation or model training.

## Architectural style
Use a Modular Monolith:
- FastAPI backend
- PostgreSQL system of record
- SQLAlchemy and Alembic
- Pydantic for application validation
- JSON Schema Draft 2020-12 for cross-module contracts
- Docker Compose for reproducible local development
- Pytest and JSON Schema validation

Do not introduce microservices, Kubernetes, a graph database, or a message broker without demonstrated need.

## Modules

### Phishing Simulation Lab (PSL)
An independently developed in-repository module for authorized awareness simulations and controlled data generation:
- Campaign and synthetic/authorized participant management
- Safe email templates
- Local Mailpit SMTP sink by default
- Delivery event recording
- Signed, expiring tracking tokens represented in events only by opaque token IDs
- Benign landing page event recording
- Audit log and JSON event API

PSL is not a general-purpose phishing platform. It must not collect passwords, MFA codes, session cookies, or other authentication secrets. Real external delivery is disabled by default and requires separate authorization and controls.

### Ingestion
Connectors collect PSL and Wazuh events. Sysmon telemetry is initially collected through Wazuh integration.
Responsibilities: source registration/health, incremental collection, checkpoints, idempotency, raw payload retention, retry/quarantine, source identity, collection timestamps.

### Normalization
Maps source events to Canonical Event v1.0.0. It validates schemas, normalizes fields and timestamps, preserves unknown source fields in raw storage, records warnings, and applies data minimization.

### Entity resolution
Creates stable references for users, hosts, IPs, domains, URLs, files, processes, and other entities. Matching is scope-aware. Ambiguous matches remain unresolved; names or IP addresses alone are not universal identity keys.

### Evidence and graph
Stores evidence records, graph nodes, and graph edges. Every edge references evidence or a documented derivation record. Relationship bases are direct_observation, derived, and temporal_association. Temporal association is not causality.

### Evidence Explorer API
Provides incident-scoped retrieval of events, entities, evidence, graph relationships, timelines, and source health. A full SOC dashboard is out of scope.

## Data flow
1. PSL and Wazuh produce source events.
2. Connectors preserve raw payloads.
3. Ingestion records source identity, source event ID, collection time, and captured-byte digest.
4. Source validation runs.
5. Normalizers produce canonical events.
6. Entity resolution attaches scoped entity references.
7. Evidence records and graph nodes/edges are constructed.
8. APIs expose traceable events and relationships.

## Trust boundaries
Treat logs, email content, URLs, command lines, and enrichment as untrusted data. Never execute telemetry content. Permissions are deterministic application controls, not model outputs. Keep secrets out of schemas, fixtures, logs, and Git. Hashes detect post-capture changes but do not prove source authenticity. Missing telemetry is an observability gap, not proof of absence. Link access is not proof of human intent because scanners may prefetch URLs.

## Phase 1 non-goals
Hypothesis Engine, Adaptive Evidence Acquisition, multi-agent collaboration, SFT/DPO/RL, GPU training, automated response/SOAR, full SOC dashboard, and broad multi-SIEM support.
