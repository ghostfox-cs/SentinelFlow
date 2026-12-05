import json
import os
import subprocess
import sys
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from sentinelflow import ingestion
from sentinelflow.contracts import ROOT
from sentinelflow.database import make_engine, make_session_factory
from sentinelflow.main import create_app
from sentinelflow.models import SourceImportBatch, SourceImportRow
from sentinelflow.replay import REFERENCE_CASE
from sentinelflow.serialization import json_line


def _cli(database, *args):
    env = {**os.environ, "SENTINELFLOW_DATABASE_URL": database.render_as_string(hide_password=False)}
    return subprocess.run(
        [sys.executable, "-m", "sentinelflow.cli", *map(str, args)],
        cwd=ROOT, env=env, capture_output=True, text=True, timeout=15, check=False,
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
    finally:
        engine.dispose()
