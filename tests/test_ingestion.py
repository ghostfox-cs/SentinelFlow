import json
import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from uuid import UUID, uuid4

import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import func, select, text, update

from sentinelflow import evidence, ingestion
from sentinelflow.contracts import ROOT, validate_event
from sentinelflow.database import make_engine, make_session_factory
from sentinelflow.main import create_app
from sentinelflow.models import CanonicalEvent, SourceImportBatch, SourceImportRow
from sentinelflow.replay import REFERENCE_CASE
from sentinelflow.serialization import json_line


def _cli(database, *args, decode_output=True):
    env = {**os.environ, "SENTINELFLOW_DATABASE_URL": database.render_as_string(hide_password=False)}
    return subprocess.run(
        [sys.executable, "-m", "sentinelflow.cli", *map(str, args)],
        cwd=ROOT, env=env, capture_output=True, text=decode_output, timeout=15, check=False,
    )


def _read_rows(file):
    return [json.loads(line) for line in file.read_bytes().splitlines()]


def test_cli_accepts_reference_and_lab_exports(postgres_url, tmp_path):
    engine = make_engine(postgres_url)
    try:
        with TestClient(create_app(postgres_url), base_url="http://localhost") as client:
            route = client.post("/lab", follow_redirects=False).headers["location"]
            assert client.post(f"{route}/replay", follow_redirects=False).status_code == 303
            for name in ("events.jsonl", "terminal.jsonl"):
                download = client.get(f"{route}/{name}")
                assert download.status_code == 200
                (tmp_path / name).write_bytes(download.content)

        datasets = [
            ("wazuh", REFERENCE_CASE / "wazuh.jsonl", "id", 2),
            ("psl", REFERENCE_CASE / "psl.jsonl", "event_id", 3),
            ("wazuh", tmp_path / "terminal.jsonl", "id", 2),
            ("psl", tmp_path / "events.jsonl", "event_id", 5),
        ]
        golden = {
            row["source"]["source_event_id"]: row
            for row in _read_rows(REFERENCE_CASE / "canonical.jsonl")
        }
        for connector, file, id_field, count in datasets:
            result = _cli(postgres_url, f"ingest-{connector}", file)
            assert result.returncode == 0, result.stderr
            manifest = json.loads(result.stdout)
            assert manifest["connector"] == connector
            assert manifest["input_name"] == file.name
            assert manifest["received"] == manifest["accepted"] == count
            assert manifest["rejected"] == 0

            native = _read_rows(file)
            assert [row["source_event_id"] for row in manifest["records"]] == [
                event[id_field] for event in native
            ]
            assert all(row["status"] == "accepted" and row["reason"] is None for row in manifest["records"])
            batch_id = UUID(manifest["batch_id"])
            with make_session_factory(engine)() as session:
                staged = session.scalars(
                    select(SourceImportRow.payload)
                    .where(SourceImportRow.batch_id == batch_id)
                    .order_by(SourceImportRow.line_number)
                ).all()
                assert list(staged) == native
            saved = _cli(postgres_url, "import-report", batch_id)
            assert saved.returncode == 0, saved.stderr
            assert json.loads(saved.stdout) == manifest

            exported = _cli(postgres_url, "export-canonical", batch_id)
            assert exported.returncode == 0, exported.stderr
            events = [json.loads(line) for line in exported.stdout.splitlines()]
            assert len(events) == count
            for source_line, event, row in zip(file.read_bytes().splitlines(), events, manifest["records"], strict=True):
                validate_event("canonical", event)
                assert event["event_id"] == row["canonical_event_id"]
                assert event["source"]["source_event_id"] == row["source_event_id"]
                assert event["raw_event"]["storage_ref"] == f"import://{batch_id}/{row['line']}"
                assert event["evidence_refs"] == [f"{batch_id}:{row['line']}"]
                assert event["raw_event"]["payload_sha256"] == sha256(source_line).hexdigest()
                expected = golden.get(row["source_event_id"])
                if expected:
                    assert event["time"]["event_time"] == expected["time"]["event_time"]
                    for field in ("event_type", "event_action", "event_outcome", "attributes"):
                        assert event[field] == expected[field]
    finally:
        engine.dispose()


def test_mixed_wazuh_reports_bad_lines_and_keeps_later_events(postgres_url, tmp_path):
    process, network = _read_rows(REFERENCE_CASE / "wazuh.jsonl")
    missing_id = {key: value for key, value in process.items() if key != "id"}
    unsupported = json.loads(json.dumps(process))
    unsupported["data"]["win"]["system"]["eventID"] = "5"
    invalid_port = json.loads(json.dumps(network))
    invalid_port["data"]["win"]["eventdata"]["destinationPort"] = "70000"
    invalid_time = {**process, "timestamp": "2026-12-05T18:00:14.550"}
    mixed = tmp_path / "alerts.json"
    mixed.write_bytes(b"".join([
        b"\xef\xbb\xbf" + json_line(process).replace(b"\n", b"\r\n"),
        b'{"broken":\n',
        json_line(missing_id),
        json_line(unsupported),
        json_line(invalid_port),
        json_line(invalid_time),
        b"\xff\n",
        json_line(network),
    ]))
    result = _cli(postgres_url, "ingest-wazuh", mixed)
    assert result.returncode == 1 and result.stdout, result.stderr
    manifest = json.loads(result.stdout)
    assert (manifest["received"], manifest["accepted"], manifest["rejected"]) == (8, 2, 6)
    assert [row["line"] for row in manifest["records"]] == list(range(1, 9))
    assert [row["error_code"] for row in manifest["records"]] == [
        None, "invalid_json", "missing_wazuh_field", "unsupported_wazuh_event",
        "invalid_wazuh_field", "invalid_wazuh_field", "invalid_utf8", None,
    ]
    assert "destinationPort" in manifest["records"][4]["reason"]
    assert "explicit UTC offset" in manifest["records"][5]["reason"]
    assert manifest["records"][-1]["source_event_type"] == "3"
    assert all(
        row["reason"] and row["source_event_id"] is None
        for row in manifest["records"] if row["status"] == "rejected"
    )
    saved = _cli(postgres_url, "import-report", manifest["batch_id"])
    assert saved.returncode == 0
    assert json.loads(saved.stdout) == manifest


def test_psl_required_fields_and_json_errors_use_same_manifest(postgres_url, tmp_path):
    first = _read_rows(REFERENCE_CASE / "psl.jsonl")[0]
    missing = {key: value for key, value in first.items() if key != "event_id"}
    lines = [
        json_line(first), json_line(missing), b"[]\n", b'{"x":1,"x":2}\n',
        b'{"x":"\\u0000"}\n', b'{"x":1e9999}\n',
    ]
    sample = tmp_path / "psl.jsonl"
    sample.write_bytes(b"".join(lines))
    result = _cli(postgres_url, "ingest-psl", sample)
    assert result.returncode == 1 and result.stdout, result.stderr
    manifest = json.loads(result.stdout)
    assert (manifest["received"], manifest["accepted"], manifest["rejected"]) == (6, 1, 5)
    assert [row["error_code"] for row in manifest["records"]] == [
        None, "invalid_psl_event", "invalid_json_object", "duplicate_json_key",
        "invalid_json_value", "invalid_json_value",
    ]
    assert "missing event_id" in manifest["records"][1]["reason"]
    unknown = _cli(postgres_url, "import-report", uuid4())
    assert unknown.returncode == 2 and "not found" in unknown.stderr


def test_interrupted_import_rolls_back_written_rows(postgres_url, monkeypatch):
    engine = make_engine(postgres_url)
    sessions = make_session_factory(engine)
    record = _read_rows(REFERENCE_CASE / "psl.jsonl")[0]
    monkeypatch.setattr(ingestion, "INSERT_CHUNK", 1)

    def interrupted():
        yield json_line(record)
        raise OSError("read interrupted")

    try:
        with pytest.raises(OSError, match="read interrupted"):
            with sessions.begin() as session:
                ingestion.stage_import(session, "psl", interrupted(), "interrupted.jsonl")
        with sessions() as session:
            assert session.scalar(
                select(SourceImportBatch.id).where(SourceImportBatch.input_name == "interrupted.jsonl")
            ) is None
            assert session.scalar(select(func.count()).select_from(CanonicalEvent)) == 0
    finally:
        engine.dispose()


def test_reimport_and_conflict_preserve_first_event_and_both_payloads(postgres_url, tmp_path):
    original = _read_rows(REFERENCE_CASE / "psl.jsonl")[0]
    original["occurred_at"] = "2026-12-05T18:00:00.123456789+08:00"
    original_bytes = b"\xef\xbb\xbf" + json_line(original).removesuffix(b"\n")
    changed = {**original, "emitted_at": "2026-12-05T10:00:05Z"}
    source = tmp_path / "first.jsonl"
    source.write_bytes(original_bytes + b"\r\n")
    result = _cli(postgres_url, "ingest-psl", source)
    assert result.returncode == 0, result.stderr
    first = json.loads(result.stdout)
    assert (first["accepted"], first["duplicate"], first["conflict"]) == (1, 0, 0)

    repeated = _cli(postgres_url, "ingest-psl", source)
    assert repeated.returncode == 0, repeated.stderr
    replay = json.loads(repeated.stdout)
    assert (replay["accepted"], replay["duplicate"], replay["conflict"]) == (0, 1, 0)

    source = tmp_path / "mixed.jsonl"
    reformatted = json.dumps(original, separators=(",", ":")).encode()
    changed_bytes = json_line(changed).removesuffix(b"\n")
    source.write_bytes(b"\n".join([reformatted, changed_bytes, b"invalid"]) + b"\n")
    result = _cli(postgres_url, "ingest-psl", source)
    assert result.returncode == 1, result.stderr
    later = json.loads(result.stdout)
    assert (later["accepted"], later["duplicate"], later["conflict"], later["rejected"]) == (0, 1, 1, 1)
    canonical_id = first["records"][0]["canonical_event_id"]
    assert replay["records"][0]["canonical_event_id"] == canonical_id
    assert [row["status"] for row in later["records"]] == ["duplicate", "conflict", "rejected"]
    assert [row["canonical_event_id"] for row in later["records"]] == [canonical_id, canonical_id, None]
    assert later["records"][1]["error_code"] == "source_identity_conflict"
    saved = _cli(postgres_url, "import-report", later["batch_id"])
    assert saved.returncode == 0 and json.loads(saved.stdout) == later
    export = _cli(postgres_url, "export-canonical", later["batch_id"])
    assert export.returncode == 0 and export.stdout == ""

    engine = make_engine(postgres_url)
    try:
        with make_session_factory(engine)() as session:
            event = session.scalars(select(CanonicalEvent)).one()
            assert event.id == UUID(canonical_id)
            assert event.payload["time"]["event_time"] == "2026-12-05T10:00:00.123456789Z"
            assert event.payload["raw_event"]["payload_sha256"] == sha256(original_bytes).hexdigest()
            first_row = session.get(SourceImportRow, (UUID(first["batch_id"]), 1))
            conflict = session.get(SourceImportRow, (UUID(later["batch_id"]), 2))
            assert first_row.payload == original and first_row.raw_bytes == original_bytes
            assert conflict.payload == changed and conflict.raw_bytes == changed_bytes
    finally:
        engine.dispose()


def test_psl_link_classification_and_method_survive_ingest_and_export(postgres_url, tmp_path):
    _, access, _ = _read_rows(REFERENCE_CASE / "psl.jsonl")
    valid_pairs = [
        ("unknown", "not_assessed"),
        ("unknown", "heuristic"),
        ("suspected_automated", "heuristic"),
        ("human_interaction_unverified", "heuristic"),
        ("human_confirmed", "explicit_user_confirmation"),
    ]
    rows = [
        {**access, "event_id": str(uuid4()), "interaction": {
            **access["interaction"], "access_classification": classification, "classification_method": method,
        }}
        for classification, method in [*valid_pairs, ("human_confirmed", "heuristic")]
    ]
    source = tmp_path / "link-access.jsonl"
    source.write_bytes(b"".join(json_line(row) for row in rows))
    result = _cli(postgres_url, "ingest-psl", source)
    assert result.returncode == 1, result.stderr
    batch = json.loads(result.stdout)
    assert (batch["accepted"], batch["rejected"]) == (5, 1)
    assert batch["records"][-1]["error_code"] == "invalid_psl_event"

    exported = _cli(postgres_url, "export-canonical", batch["batch_id"])
    assert exported.returncode == 0, exported.stderr
    canonical = [json.loads(line) for line in exported.stdout.splitlines()]
    assert all(row["event_type"] == "email.link_accessed" and row["event_outcome"] == "unknown" for row in canonical)
    assert [
        (row["attributes"]["access_classification"], row["attributes"]["classification_method"])
        for row in canonical
    ] == valid_pairs


def test_concurrent_batches_deduplicate_overlapping_events(postgres_url):
    lines = (REFERENCE_CASE / "wazuh.jsonl").read_bytes().splitlines(keepends=True)
    engine = make_engine(postgres_url)
    sessions = make_session_factory(engine)

    def import_lines(name, dataset):
        with sessions.begin() as session:
            return ingestion.stage_import(session, "wazuh", dataset, name)

    try:
        with ThreadPoolExecutor(max_workers=2) as pool:
            first = pool.submit(import_lines, "first.jsonl", lines)
            second = pool.submit(import_lines, "second.jsonl", list(reversed(lines)))
            manifests = [first.result(timeout=10), second.result(timeout=10)]
        assert sorted((batch["accepted"], batch["duplicate"]) for batch in manifests) == [(0, 2), (2, 0)]
        with sessions() as session:
            assert session.scalar(select(func.count()).select_from(CanonicalEvent)) == 2
    finally:
        engine.dispose()


@pytest.mark.parametrize("postgres_url", ["0003"], indirect=True)
def test_0003_import_remains_readable_after_upgrade(postgres_url, monkeypatch):
    monkeypatch.setenv("SENTINELFLOW_DATABASE_URL", postgres_url.render_as_string(hide_password=False))
    config = Config(str(ROOT / "alembic.ini"))
    engine = make_engine(postgres_url)
    batch_id = uuid4()
    source = _read_rows(REFERENCE_CASE / "psl.jsonl")[0]
    try:
        with engine.begin() as connection:
            connection.execute(text(
                "INSERT INTO source_import_batches (id, connector, input_name, imported_at) "
                "VALUES (:id, 'psl', 'legacy.jsonl', now())"
            ), {"id": batch_id})
            connection.execute(text(
                "INSERT INTO source_import_rows "
                "(batch_id, line_number, status, source_event_id, source_instance_id, source_event_type, payload) "
                "VALUES (:id, 1, 'accepted', :source_id, :instance, :event_type, CAST(:payload AS jsonb))"
            ), {
                "id": batch_id, "source_id": source["event_id"],
                "instance": source["source"]["source_instance_id"],
                "event_type": source["event_type"], "payload": json.dumps(source),
            })

        command.upgrade(config, "head")
        command.check(config)
        result = _cli(postgres_url, "import-report", batch_id)
        assert result.returncode == 0, result.stderr
        report = json.loads(result.stdout)
        assert report["accepted"] == 1 and report["records"][0]["canonical_event_id"] is None
        assert _cli(postgres_url, "export-canonical", batch_id).stdout == ""

        with make_session_factory(engine)() as session:
            legacy = session.get(SourceImportRow, (batch_id, 1))
            assert legacy.payload == source and legacy.raw_bytes is None

        current = _cli(postgres_url, "ingest-psl", REFERENCE_CASE / "psl.jsonl")
        assert current.returncode == 0 and json.loads(current.stdout)["accepted"] == 3
    finally:
        engine.dispose()


@pytest.mark.parametrize(("connector", "count"), [("wazuh", 2), ("psl", 3)])
def test_evidence_cli_locates_originals_and_rejects_changed_files(postgres_url, tmp_path, connector, count):
    source = REFERENCE_CASE / f"{connector}.jsonl"
    imported = _cli(postgres_url, f"ingest-{connector}", source)
    assert imported.returncode == 0, imported.stderr
    batch_id = json.loads(imported.stdout)["batch_id"]

    report = _cli(postgres_url, "evidence-manifest", batch_id)
    assert report.returncode == 0, report.stderr
    manifest = json.loads(report.stdout)
    assert manifest["input_name"] == source.name
    assert manifest["canonical_events"] == manifest["linked"] == count
    assert manifest["source_coverage"] == 1.0
    for number, (record, line) in enumerate(
        zip(manifest["records"], source.read_bytes().splitlines(), strict=True), start=1,
    ):
        assert record["storage_ref"] == f"import://{batch_id}/{number}"
        assert record["evidence_id"] == f"{batch_id}:{number}"
        assert record["expected_sha256"] == sha256(line).hexdigest()

    first_event = manifest["records"][0]["event_id"]
    exported = _cli(postgres_url, "export-evidence", first_event, decode_output=False)
    assert exported.returncode == 0, exported.stderr
    assert exported.stdout == source.read_bytes().splitlines()[0]

    verified = _cli(postgres_url, "verify-evidence", batch_id, "--file", source)
    assert verified.returncode == 0, verified.stderr
    original = json.loads(verified.stdout)
    assert original["status"] == "passed" and original["verified"] == count
    assert all(row["stored"]["status"] == row["file"]["status"] == "verified" for row in original["records"])

    altered = tmp_path / "changed.jsonl"
    altered.write_bytes(b" " + source.read_bytes())
    checked = _cli(postgres_url, "verify-evidence", batch_id, "--file", altered)
    assert checked.returncode == 1, checked.stderr
    failed = json.loads(checked.stdout)
    assert failed["status"] == "failed" and failed["failed"] == 1
    assert failed["records"][0]["stored"]["status"] == "verified"
    assert failed["records"][0]["file"]["status"] == "hash_mismatch"
    assert all(row["verified"] for row in failed["records"][1:])

    for result in (original, failed):
        saved = _cli(postgres_url, "evidence-report", result["verification_id"])
        assert saved.returncode == 0 and json.loads(saved.stdout) == result


def test_evidence_preserves_bom_and_mixed_line_positions_and_detects_database_changes(postgres_url):
    first, second = (REFERENCE_CASE / "wazuh.jsonl").read_bytes().splitlines()
    original = [b"\xef\xbb\xbf" + first + b"\r\n", b"bad JSON\r\n", second + b"\n"]
    engine = make_engine(postgres_url)
    sessions = make_session_factory(engine)
    try:
        with sessions.begin() as session:
            report = ingestion.stage_import(session, "wazuh", original, "mixed.jsonl")
        batch_id = UUID(report["batch_id"])
        first_event = UUID(report["records"][0]["canonical_event_id"])
        with sessions.begin() as session:
            good = evidence.verify_evidence(session, batch_id, original)
            truncated = evidence.verify_evidence(session, batch_id, original[:2])
            assert good["status"] == "passed"
            assert [row["line"] for row in good["records"]] == [1, 3]
            assert good["records"][0]["expected_sha256"] == sha256(b"\xef\xbb\xbf" + first).hexdigest()
            assert truncated["records"][1]["file"]["status"] == "missing"
            assert truncated["status"] == "failed"

        with sessions.begin() as session:
            session.execute(
                update(SourceImportRow)
                .where(SourceImportRow.batch_id == batch_id, SourceImportRow.line_number == 1)
                .values(raw_bytes=b"changed after capture")
            )
        with sessions.begin() as session:
            changed = evidence.verify_evidence(session, batch_id, original)
            assert changed["records"][0]["stored"]["status"] == "hash_mismatch"
            assert changed["records"][0]["file"]["status"] == "verified"
            assert changed["status"] == "failed" and changed["source_coverage"] == 1.0
            assert evidence.evidence_report(session, UUID(good["verification_id"])) == good
            with pytest.raises(evidence.EvidenceIntegrityError):
                evidence.export_evidence(session, first_event)

        with sessions.begin() as session:
            session.execute(text("SET LOCAL session_replication_role = replica"))
            row = session.get(SourceImportRow, (batch_id, 1))
            row.raw_bytes = b"\xef\xbb\xbf" + first
            event = session.get(CanonicalEvent, first_event)
            event.payload = {**event.payload, "evidence_refs": []}
        with sessions.begin() as session:
            broken_link = evidence.verify_evidence(session, batch_id, original)
            assert broken_link["status"] == "failed" and broken_link["source_coverage"] == 0.5
            assert broken_link["records"][0]["link_status"] == "invalid_reference"
            assert broken_link["records"][0]["stored"]["status"] == "verified"
    finally:
        engine.dispose()


@pytest.mark.parametrize("postgres_url", ["0004"], indirect=True)
def test_evidence_upgrade_links_task05_events_and_empty_batches_do_not_pass(postgres_url, monkeypatch):
    monkeypatch.setenv("SENTINELFLOW_DATABASE_URL", postgres_url.render_as_string(hide_password=False))
    config = Config(str(ROOT / "alembic.ini"))
    engine = make_engine(postgres_url)
    sessions = make_session_factory(engine)
    source = (REFERENCE_CASE / "psl.jsonl").read_bytes().splitlines(keepends=True)
    try:
        with sessions.begin() as session:
            from datetime import UTC, datetime
            from sentinelflow.connectors import validate_psl
            from sentinelflow.normalization import normalize_event, source_event_uuid
            from sentinelflow.serialization import json_line, source_line_bytes
            batch_id = uuid4()
            at = datetime.now(UTC)
            session.execute(SourceImportBatch.__table__.insert().values(
                id=batch_id, connector="psl", input_name="task05.jsonl", imported_at=at,
            ))
            session.flush()
            for line, raw_line in enumerate(source, 1):
                raw = source_line_bytes(raw_line)
                payload = json.loads(raw)
                identity = validate_psl(payload)
                event_id = source_event_uuid("psl", identity, payload)
                event = normalize_event("psl", payload, identity, event_id, batch_id, line, raw, at)
                event["evidence_refs"] = []
                session.execute(CanonicalEvent.__table__.insert().values(
                    id=event_id, origin_batch_id=batch_id, origin_line_number=line,
                    source_payload_sha256=sha256(json_line(payload)).hexdigest(), payload=event,
                ))
                session.flush()
                session.execute(SourceImportRow.__table__.insert().values(batch_id=batch_id, line_number=line, status="accepted",
                                            source_event_id=identity.event_id, source_instance_id=identity.instance_id,
                                            source_event_type=identity.event_type, canonical_event_id=event_id,
                                            raw_bytes=raw, payload=payload))
        command.upgrade(config, "head")
        command.check(config)
        with sessions.begin() as session:
            restored = evidence.verify_evidence(session, batch_id)
            assert restored["status"] == "passed"
            assert restored["source_coverage"] == 1.0 and restored["verified"] == 3
            assert {row["canonical_integrity"]["digest_origin"] for row in restored["records"]} == {"at_migration"}
            repeat = ingestion.stage_import(session, "psl", source, "repeat.jsonl")
        assert repeat["accepted"] == 0 and repeat["duplicate"] == 3
        empty = _cli(postgres_url, "verify-evidence", repeat["batch_id"])
        assert empty.returncode == 2, empty.stderr
        empty_report = json.loads(empty.stdout)
        assert empty_report["status"] == "empty" and empty_report["source_coverage"] is None
    finally:
        engine.dispose()
