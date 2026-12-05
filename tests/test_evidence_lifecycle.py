import json
from pathlib import Path
from uuid import UUID

import pytest
from sqlalchemy import func, select, text
from sqlalchemy.exc import DBAPIError

from sentinelflow.database import make_engine, make_session_factory
from sentinelflow.evidence import change_evidence, evidence_manifest, inspect_evidence, lifecycle_audit
from sentinelflow.ingestion import stage_import
from sentinelflow.models import CanonicalEvent, EvidenceRecord, SourceImportRow

SAMPLE = Path("fixtures/contracts/cases/awareness-001/wazuh.jsonl")


@pytest.fixture
def sessions(postgres_url):
    engine = make_engine(postgres_url)
    try:
        yield make_session_factory(engine)
    finally:
        engine.dispose()


def _stage(session):
    first = json.loads(SAMPLE.read_bytes().splitlines()[0])
    original = b"\xef\xbb\xbf" + json.dumps(first).encode()
    duplicate = json.dumps(first, sort_keys=True).encode()
    conflict = json.dumps({**first, "location": "another-observation"}).encode()
    report = stage_import(session, "wazuh", [original + b"\r\n", duplicate + b"\n", conflict], "case.jsonl")
    return UUID(report["batch_id"]), [original, duplicate, conflict]


def _action(session, ref, action):
    return change_evidence(session, ref, action, actor="reviewer", reason="lifecycle acceptance")


def test_conflict_catalog_retains_first_observation_and_detects_independent_tampering(sessions):
    with sessions.begin() as session:
        batch, raw = _stage(session)
        catalog = evidence_manifest(session, batch)["catalog"]
        assert [entry["disposition"] for entry in catalog] == ["accepted", "duplicate", "conflict"]
        assert catalog[2]["conflicts_with_ref"] == catalog[0]["evidence_ref"]
        assert session.scalar(select(func.count()).select_from(CanonicalEvent)) == 1
        for entry, expected in zip(catalog, raw, strict=True):
            details, actual = inspect_evidence(session, entry["evidence_ref"])
            assert (details["integrity"], actual) == ("verified", expected)
        session.get(SourceImportRow, (batch, 1)).raw_bytes = b"tampered"
        session.flush()
        assert inspect_evidence(session, f"{batch}:1")[0]["reason"] == "byte_digest_mismatch"
        record = session.get(EvidenceRecord, f"{batch}:3")
        record.manifest = {**record.manifest, "disposition": "duplicate"}
        session.flush()
        assert inspect_evidence(session, record.evidence_ref)[0]["reason"] == "manifest_digest_mismatch"


def test_hold_and_audit_failure_protect_purge_and_duplicate_copies(sessions):
    with sessions.begin() as session:
        batch, raw = _stage(session)
        ref = f"{batch}:1"
        assert _action(session, ref, "restrict")["status"] == "applied"
        assert inspect_evidence(session, ref)[0]["reason"] == "restricted"
        _action(session, ref, "restore")
        _action(session, f"{batch}:2", "hold")
        assert _action(session, ref, "purge")["status"] == "denied"
        _action(session, f"{batch}:2", "release")
    with pytest.raises(DBAPIError):
        with sessions.begin() as session:
            session.execute(text("ALTER TABLE evidence_audit ADD CHECK (action <> 'purge')"))
            _action(session, ref, "purge")
    with sessions.begin() as session:
        assert inspect_evidence(session, ref)[1] == raw[0]
        assert _action(session, ref, "purge")["affected"] == 2
        for line in (1, 2):
            row = session.get(SourceImportRow, (batch, line))
            assert row.raw_bytes is None and row.payload is None
            assert inspect_evidence(session, f"{batch}:{line}")[0]["reason"] == "purged"
        assert inspect_evidence(session, f"{batch}:3")[1] == raw[2]
        assert lifecycle_audit(session, ref)["records"][-1]["action"] == "purge"
        repeated = stage_import(session, "wazuh", [raw[1]], "repeat.jsonl")
        assert inspect_evidence(session, f"{repeated['batch_id']}:1")[0]["reason"] == "purged"
