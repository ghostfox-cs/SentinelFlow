# SentinelFlow

**Evidence-Driven Autonomous Security Investigation Platform**  
**证据驱动的自主安全调查平台**

SentinelFlow is developed in phases. Phase 1 establishes a trustworthy cross-layer evidence foundation using a modular monolith, PostgreSQL, FastAPI, Wazuh/Sysmon telemetry, and an independently developed Phishing Simulation Lab for authorized local security-awareness experiments.

## Current status

- Phase 1: Contract-First Development
- Contracts: v1.0.0 reviewed and frozen as the Phase 1 implementation baseline
- Application implementation: not started
- Model training: out of Phase 1 scope

## Repository map

- `schemas/v1/`: versioned JSON Schema contracts
- `fixtures/contracts/`: positive and negative contract fixtures
- `docs/architecture/`: Phase 1 architecture and data flow
- `docs/contracts/`: provenance, versioning, mapping, and validation rules
- `docs/decisions/`: architecture decision records
- `scripts/`: contract validation utilities

## Validate contracts

```bash
python -m pip install -r requirements-contracts.txt
python scripts/validate_contracts.py
```

## Principles

- Preserve raw source payloads separately from normalized events.
- Every normalized event retains source identity and a raw-event reference.
- Flexible attributes/extensions reject sensitive key names recursively; application-level redaction remains mandatory.
- Every graph relationship must be evidence-backed or have a documented derivation.
- Temporal proximity is not causality.
- Missing telemetry is a coverage gap, not proof of absence.
- SHA-256 verifies captured-byte integrity after collection; it does not prove source authenticity.
- PSL uses synthetic/authorized participants and a local Mailpit sink by default. It never collects passwords, MFA codes, cookies, or other credentials.
- Security permissions are enforced by deterministic controls, never learned policies.

See `docs/contracts/README.md` before implementing producers or consumers.
