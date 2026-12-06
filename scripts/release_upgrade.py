"""Verify a real 0006 upgrade and isolated backup restore against the pinned baseline."""

import argparse
import json
import os
import subprocess
import sys
from contextlib import contextmanager
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4

from fastapi.testclient import TestClient
from sqlalchemy import func, select, table, text
from sqlalchemy.engine import make_url

from sentinelflow.database import make_engine
from sentinelflow.main import create_app

BASELINE = "9363d29bd74a2412245383261a7de726d136d36081dd64a323bee749abc41e78"
FIXTURE = "fixtures/contracts/cases/awareness-001"
COUNT_TABLES = ("source_import_batches", "source_import_rows", "canonical_events",
                "graph_snapshots", "graph_nodes", "graph_edges", "graph_edge_evidence")


def _run(args, *, url=None, cwd=None, good=True, pg=False):
    env = os.environ.copy()
    if url is not None:
        env["SENTINELFLOW_DATABASE_URL"] = url.render_as_string(hide_password=False)
        if pg:
            env.update(PGHOST=url.host or "localhost", PGPORT=str(url.port or 5432),
                       PGUSER=url.username or "", PGPASSWORD=url.password or "", PGDATABASE=url.database)
    result = subprocess.run(args, cwd=cwd, env=env, capture_output=True, timeout=180)
    if (result.returncode == 0) != good:
        raise RuntimeError(f"{Path(args[0]).name} returned unexpected exit code {result.returncode}")
    return result


def _cli(cwd, url, *args):
    return _run([sys.executable, "-m", "sentinelflow.cli", *map(str, args)], url=url, cwd=cwd).stdout


def _migrate(cwd, url, good=True):
    return _run([sys.executable, "-m", "alembic", "upgrade", "head"], url=url, cwd=cwd, good=good)


def _measure(url):
    engine = make_engine(url)
    try:
        with engine.connect() as connection:
            return {"migration": connection.scalar(text("SELECT version_num FROM alembic_version")),
                    "counts": {name: connection.scalar(select(func.count()).select_from(table(name)))
                               for name in COUNT_TABLES}}
    finally:
        engine.dispose()


@contextmanager
def _database(admin_url):
    name = f"sf_release_{uuid4().hex}"
    engine = make_engine(admin_url)
    try:
        with engine.connect().execution_options(isolation_level="AUTOCOMMIT") as connection:
            connection.execute(text(f'CREATE DATABASE "{name}"'))
            try:
                yield admin_url.set(database=name)
            finally:
                connection.execute(text(f'DROP DATABASE "{name}" WITH (FORCE)'))
    finally:
        engine.dispose()


def _ready(url):
    with TestClient(create_app(url.render_as_string(hide_password=False)), base_url="http://localhost") as client:
        return client.get("/ready").status_code


def _compare(cwd, url, snapshot, original):
    graph = json.loads(_cli(cwd, url, "show-graph", snapshot))
    for key in ("snapshot_id", "case_id", "gaps", "nodes", "edges", "evidence"):
        if graph[key] != original[key]:
            raise RuntimeError(f"Historical graph changed at {key}")


def _seed(old, database):
    batches = {connector: json.loads(_cli(old, database, f"ingest-{connector}", f"{FIXTURE}/{connector}.jsonl"))
               for connector in ("psl", "wazuh")}
    original = json.loads(_cli(old, database, "build-graph", *(item["batch_id"] for item in batches.values()),
                               "--scenario", f"{FIXTURE}/scenario.json"))
    expected_rows = {
        row["canonical_event_id"]: sha256(_cli(old, database, "export-evidence", row["canonical_event_id"])).hexdigest()
        for batch in batches.values() for row in batch["records"]
    }
    return batches, original, expected_rows


def _compare_raw(cwd, url, expected_hashes):
    for event_id, digest in expected_hashes.items():
        if sha256(_cli(cwd, url, "export-evidence", event_id)).hexdigest() != digest:
            raise RuntimeError("Historical evidence digest changed")


def _run_rehearsal(admin_url, old, current, scratch, result):
    with _database(admin_url) as database:
        _migrate(old, database)
        batches, original, expected_hashes = _seed(old, database)
        snapshot = original["snapshot_id"]
        result["before"] = _measure(database)
        if result["before"]["migration"] != "0006" or _ready(database) != 503:
            raise RuntimeError("Baseline migration or readiness did not match expectations")

        backup = scratch / "baseline.dump"
        _run(["pg_dump", "--format=custom", "--no-owner", "--file", str(backup)], url=database, pg=True)
        with backup.open("rb") as stream:
            from hashlib import file_digest
            result["backup_sha256"] = file_digest(stream, "sha256").hexdigest()
        _migrate(current, database)
        result["after"] = _measure(database)
        if result["before"]["counts"] != result["after"]["counts"] or _ready(database) != 200:
            raise RuntimeError("Upgrade changed baseline counts or did not become ready")
        _compare(current, database, snapshot, original)
        _compare_raw(current, database, expected_hashes)
        result["historical_snapshot_id"] = snapshot
        result["verified_originals"] = len(expected_hashes)

        new = json.loads(_cli(current, database, "build-graph", *(item["batch_id"] for item in batches.values()),
                              "--scenario", f"{FIXTURE}/scenario.json", "--supersedes", snapshot))
        frozen = json.loads(_cli(current, database, "export-snapshot", new["snapshot_id"]))
        if (frozen["snapshot"]["supersedes_snapshot_id"] != snapshot or len(frozen["timeline"]) != len(expected_hashes)
                or frozen["snapshot"]["nodes"] != original["nodes"] or frozen["snapshot"]["edges"] != original["edges"]):
            raise RuntimeError("The historically seeded graph did not rebuild correctly")
        result["rebuilt_snapshot_id"] = new["snapshot_id"]
        result["repeat_new"] = {}
        for connector, batch in batches.items():
            repeated = json.loads(_cli(current, database, f"ingest-{connector}", f"{FIXTURE}/{connector}.jsonl"))
            if repeated["accepted"] != 0 or repeated["duplicate"] != batch["accepted"]:
                raise RuntimeError("Replaying a baseline connector created a new event")
            key = "canonical_event_id"
            if [row[key] for row in repeated["records"]] != [row[key] for row in batch["records"]]:
                raise RuntimeError("Replaying a baseline connector changed canonical IDs")
            result["repeat_new"][connector] = repeated["accepted"]

        with _database(admin_url) as broken:
            _migrate(old, broken)
            engine = make_engine(broken)
            try:
                with engine.begin() as connection:
                    connection.execute(text("CREATE TABLE evidence_catalog (failure_fixture integer)"))
            finally:
                engine.dispose()
            migration = _migrate(current, broken, good=False)
            result["simulated_migration_exit_code"] = migration.returncode
            result["failed_readiness"] = _ready(broken)
            if result["failed_readiness"] != 503 or _measure(broken)["migration"] != "0006":
                raise RuntimeError("Failed migration did not roll back or block readiness")
        with _database(admin_url) as restored:
            _run(["pg_restore", "--exit-on-error", "--no-owner", "--dbname", restored.database, str(backup)], url=restored, pg=True)
            _compare(old, restored, snapshot, original)
            _compare_raw(old, restored, expected_hashes)
            result["restored"] = _measure(restored)
            if result["restored"] != result["before"]:
                raise RuntimeError("Restored row counts or migration differ from baseline")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--old-checkout", type=Path, required=True)
    args = parser.parse_args()
    old, current = args.old_checkout.resolve(), Path.cwd()
    revision = _run(["git", "rev-parse", "HEAD"], cwd=old).stdout.decode().strip()
    if revision != BASELINE:
        parser.error("Old checkout must be the archived v0.1.0-rc.1 SHA")
    result = {"baseline": BASELINE, "candidate": _run(["git", "rev-parse", "HEAD"]).stdout.decode().strip(),
              "passed": False}
    try:
        url = make_url(os.environ["SENTINELFLOW_TEST_DATABASE_URL"])
        with TemporaryDirectory(prefix="sentinelflow-release-") as scratch:
            _run_rehearsal(url, old, current, Path(scratch), result)
        result["passed"] = True
    except (OSError, RuntimeError, KeyError, subprocess.SubprocessError) as error:
        result["failure"] = str(error)
    print(json.dumps(result, indent=2))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
