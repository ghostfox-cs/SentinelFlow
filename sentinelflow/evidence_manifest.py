"""Version 1 evidence manifest construction, also used for historical backfill."""

from hashlib import sha256

from sentinelflow.serialization import json_line, timestamp


def manifest_digest(manifest):
    return sha256(b"sentinelflow:evidence:1.0.0\n" + json_line(manifest)).hexdigest()


def source_manifest(batch, line, row, raw, *, conflict_ref=None, expected=None, historical=False, content_digest=None):
    availability = "retained" if raw is not None else "legacy_unavailable"
    capture = "canonical_at_ingest" if historical and expected else (
        "first_observed_at_migration" if historical and raw is not None else
        "unavailable" if raw is None else "at_ingest"
    )
    rejected = row["status"] == "rejected"
    manifest = {
        "schema_version": "1.1.0" if rejected else "1.0.0",
        "evidence_ref": f"{batch.id}:{line}",
        "kind": "source_row",
        "disposition": row["status"],
        "origin": {
            "batch_id": str(batch.id), "line": line, "input_name": batch.input_name,
            "connector": batch.connector, "at": timestamp(batch.imported_at),
        },
        "event_id": str(row.get("canonical_event_id")) if row.get("canonical_event_id") else None,
        "conflicts_with_ref": conflict_ref,
        "byte_sha256": expected or (sha256(raw).hexdigest() if raw is not None else None),
        "size_bytes": len(raw) if raw is not None else None,
        "digest_origin": capture,
        "content_sha256": content_digest or (
            sha256(json_line(row.get("payload"))).hexdigest() if row.get("payload") is not None else None
        ),
    }
    if rejected:
        manifest["rejection"] = {"error_code": row["error_code"], "reason": row["reason"]}
    else:
        manifest["origin"].update(
            source_event_id=row["source_event_id"], source_instance_id=row["source_instance_id"],
            source_event_type=row["source_event_type"],
        )
    if row.get("source_identity") is not None:
        manifest["origin"]["identity"] = row["source_identity"]
    return manifest, availability


def scenario_manifest(ref, name, raw, at):
    return {
        "schema_version": "1.0.0", "evidence_ref": ref,
        "kind": "scenario", "disposition": "scenario",
        "origin": {"input_name": name, "at": timestamp(at)},
        "event_id": None, "conflicts_with_ref": None,
        "byte_sha256": ref.rsplit(":", 1)[-1], "size_bytes": len(raw) if raw is not None else None,
        "digest_origin": "scenario_reference",
    }
