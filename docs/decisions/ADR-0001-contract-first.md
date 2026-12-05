# ADR-0001: Contract-First Development

- Status: Accepted for the Phase 1 v1.0.0 implementation baseline
- Date: 2026-12-05
- Scope: Phase 1 — Cross-Layer Evidence Foundation

## Context

SentinelFlow integrates independent telemetry sources, beginning with the in-repository Phishing Simulation Lab (PSL) and Wazuh/Sysmon. Their identifiers, timestamps, taxonomies, and payload structures differ. Implementing connectors before agreeing on contracts would couple ingestion, normalization, graph construction, and source-specific assumptions.

## Decision

1. Define and review versioned JSON Schema contracts before implementing application modules.
2. Treat Canonical Event v1.0.0 as the normalized interface consumed by core modules.
3. Treat PSL Event v1.0.0 as a source-specific producer interface mapped by a connector.
4. Preserve raw source payloads separately from normalized records.
5. Require explicit provenance for every evidence record and graph relationship.
6. Distinguish direct observations, derived relationships, and temporal associations.
7. Never infer causality from timestamp proximity, shared IP, username, or display name alone.
8. Keep PSL inside the Phase 1 modular monolith with a separate module boundary.
9. Validate schema syntax, formats, positive fixtures, and negative fixtures in local tests and CI before application implementation.

## Consequences

Benefits: independent connector development, first-class lineage, early validation, and safer future source expansion.

Trade-offs: contract review precedes feature coding; source-specific details may remain in raw payloads or reviewed extensions. Changes to frozen v1.0.0 semantics require a new major contract version.

## Non-goals

This ADR does not authorize model training, autonomous response, multi-agent orchestration, or general-purpose phishing functionality. PSL is limited to authorized awareness simulation in local or explicitly approved test environments.

## Acceptance

Both v1.0.0 schemas pass Draft 2020-12 meta-schema validation and format-aware fixture tests. Positive and negative fixtures cover source identity, timestamp consistency, PSL event conditions, prohibited secret-like keys, delivery status semantics, and interaction classification consistency. CI runs the same validator on relevant pushes and pull requests.
