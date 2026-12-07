"""Resolve explicitly registered producers and preserve old local identity keys."""

import json
import unicodedata
from datetime import UTC, datetime
from hashlib import sha256
from uuid import NAMESPACE_URL, uuid4, uuid5

from sqlalchemy import select, text

from sentinelflow.connectors import RejectedRow
from sentinelflow.models import RegisteredSourceInstance, SourceAlias, SourceRegistration, SourceRegistryAudit
from sentinelflow.serialization import timestamp

VERSION = "1.0.0"
LEGACY_SCOPE = "local-legacy"
SINGLE_ID_CONNECTORS = frozenset({"wazuh", "otrf_sysmon", "network_sensor", "botsv3", "lanl_auth"})
PRODUCER_ALIAS_TYPE = "producer_identity"
ASSIGNMENT_ALIAS_TYPE = "assignment_label"


def observed_source(connector, identity, payload):
    return (payload["source"]["source_id"] if connector == "psl" else identity.instance_id,
            identity.instance_id)


def _label(value):
    if not isinstance(value, str) or not value.strip() or len(value) > 256 or "\x00" in value:
        raise RejectedRow("invalid_source_identity", "Producer identity fields require 1 to 256 characters")
    return unicodedata.normalize("NFC", value).strip().casefold()


def _alias_key(producer, instance):
    # Fixed length keeps even the largest internationalized key indexable.
    return sha256(json.dumps([_label(producer), _label(instance)], ensure_ascii=False).encode()).hexdigest()


def _assignment_alias_key(label):
    return sha256(json.dumps([_label(label)], ensure_ascii=False).encode()).hexdigest()


def resolve_assignment_alias(session, connector, scope_id, label):
    try:
        key = (connector, scope_id, ASSIGNMENT_ALIAS_TYPE, _assignment_alias_key(label))
    except RejectedRow:
        return None
    alias = session.get(SourceAlias, key)
    if alias is None:
        return None
    return session.get(RegisteredSourceInstance, alias.instance_id)


def seed_assignment_alias(session, registration, instance, label, *, actor, reason):
    key = (registration.connector, registration.scope_id, ASSIGNMENT_ALIAS_TYPE, _assignment_alias_key(label))
    existing = session.get(SourceAlias, key)
    if existing is not None:
        if existing.instance_id != instance.id:
            raise RejectedRow("ambiguous_source_alias", "The assignment label is already reserved in this scope")
        return existing, False
    entry = SourceAlias(connector=key[0], scope_id=key[1], alias_type=key[2], normalized_value=key[3],
                        instance_id=instance.id, alias_revision=instance.identity_revision,
                        effective_at=datetime.now(UTC), approved_by=actor)
    session.add(entry)
    _audit(session, instance, "assignment_alias", actor, reason, {
        "assignment_label": label, "alias_type": ASSIGNMENT_ALIAS_TYPE,
        "alias_revision": entry.alias_revision, "effective_at": timestamp(entry.effective_at),
    })
    return entry, True


def _legacy_key(connector, producer, instance):
    return sha256(json.dumps([connector, producer, instance], ensure_ascii=True).encode()).hexdigest()


def _lock_registry(session, *, read=False):
    mode = "SHARE" if read else "SHARE ROW EXCLUSIVE"
    session.execute(text(f"LOCK TABLE source_registrations IN {mode} MODE"))


def _audit(session, instance, action, actor, reason, result):
    session.add(SourceRegistryAudit(id=uuid4(), instance_id=instance.id, at=datetime.now(UTC),
                                    actor=actor, action=action, reason=reason, result=result))


def registration_record(registration, instance):
    return {
        "schema_version": VERSION, "registration_id": str(registration.id), "instance_id": str(instance.id),
        "connector": registration.connector, "scope_id": registration.scope_id, "tenant": registration.tenant,
        "registration_status": registration.status, "instance_status": instance.status,
        "identity_revision": instance.identity_revision, "registration_revision": registration.identity_revision,
        "producer_id": instance.producer_id, "producer_instance": instance.producer_instance,
        "legacy_identity_key": instance.legacy_key,
        "ownership": "pending" if instance.legacy_key else "registered",
    }


def _reserve_alias(session, registration, instance, producer, producer_instance, actor, *, primary=False):
    key = (registration.connector, registration.scope_id, "producer_identity",
           _alias_key(producer, producer_instance))
    existing = session.get(SourceAlias, key)
    if existing is not None:
        if existing.instance_id != instance.id:
            raise RejectedRow("ambiguous_source_alias", "The producer identity is already reserved in this scope")
        return existing, False
    if not primary:
        instance.identity_revision += 1
        registration.identity_revision += 1
    entry = SourceAlias(connector=key[0], scope_id=key[1], alias_type=key[2], normalized_value=key[3],
                        instance_id=instance.id, alias_revision=instance.identity_revision,
                        effective_at=datetime.now(UTC), approved_by=actor)
    session.add(entry)
    return entry, True


def register_source(session, connector, scope, producer, producer_instance, *, actor, reason,
                    tenant=None, registration_id=None):
    if connector not in (SINGLE_ID_CONNECTORS | {"psl"}) or not scope.strip() or len(scope) > 128 or scope == LEGACY_SCOPE:
        raise RejectedRow("invalid_source_scope", "A non-reserved scope and supported connector are required")
    if not actor.strip() or not reason.strip() or (tenant is not None and len(tenant) > 128):
        raise RejectedRow("invalid_source_registration", "Approval, reason and a valid tenant label are required")
    if connector in SINGLE_ID_CONNECTORS and producer != producer_instance:
        raise RejectedRow("invalid_source_identity", "This connector requires the same producer and instance label")
    _lock_registry(session)
    if registration_id is None:
        registration = SourceRegistration(id=uuid4(), connector=connector, scope_id=scope, tenant=tenant,
                                          status="active", identity_revision=1)
        session.add(registration)
    else:
        registration = session.get(SourceRegistration, registration_id)
        if (registration is None or registration.connector != connector or registration.scope_id != scope
                or registration.tenant != tenant or registration.status != "active"):
            raise RejectedRow("source_scope_mismatch", "Registration, connector, scope and tenant must match")
        registration.identity_revision += 1
    session.flush()
    instance = RegisteredSourceInstance(id=uuid4(), registration_id=registration.id,
                                        producer_id=producer, producer_instance=producer_instance,
                                        status="active", identity_revision=1)
    session.add(instance)
    session.flush()
    _reserve_alias(session, registration, instance, producer, producer_instance, actor, primary=True)
    result = registration_record(registration, instance)
    _audit(session, instance, "register", actor, reason, result)
    return result


def legacy_instance(session, connector, producer, producer_instance, *, backfill=False):
    key = _legacy_key(connector, producer, producer_instance)
    instance_id = uuid5(NAMESPACE_URL, f"sentinelflow:legacy-source:instance:{key}")
    instance = session.get(RegisteredSourceInstance, instance_id)
    if instance is not None:
        return session.get(SourceRegistration, instance.registration_id), instance
    registration = SourceRegistration(id=uuid5(NAMESPACE_URL, f"sentinelflow:legacy-source:registration:{key}"),
                                      connector=connector, scope_id=LEGACY_SCOPE, status="active",
                                      identity_revision=1)
    session.add(registration)
    session.flush()
    instance = RegisteredSourceInstance(id=instance_id, registration_id=registration.id,
                                        producer_id=producer, producer_instance=producer_instance,
                                        legacy_key=key, status="active", identity_revision=1)
    session.add(instance)
    session.flush()
    _audit(session, instance, "backfill" if backfill else "observe_legacy", "migration:0009" if backfill else "local",
           "Exact historical producer key; environment ownership pending", registration_record(registration, instance))
    return registration, instance


def resolve_source(session, connector, observed, *, instance_id, scope, allow_local):
    producer, instance_name = observed
    if instance_id is None:
        if not allow_local or scope not in {None, LEGACY_SCOPE}:
            raise RejectedRow("source_unregistered", "Select a registered instance and its scope")
        _label(producer)
        _label(instance_name)
        registration, instance = legacy_instance(session, connector, producer, instance_name)
        alias = None
        match = "legacy_exact"
    else:
        instance = session.get(RegisteredSourceInstance, instance_id)
        if instance is None:
            raise RejectedRow("source_unregistered", "Source instance was not found")
        registration = session.get(SourceRegistration, instance.registration_id)
        if registration.connector != connector or registration.scope_id != scope:
            raise RejectedRow("source_scope_mismatch", "The declared connector or scope does not match the registration")
        if instance.legacy_key:
            if observed != (instance.producer_id, instance.producer_instance):
                raise RejectedRow("source_identity_mismatch", "Producer does not match the historical key")
            alias, match = None, "legacy_exact"
        else:
            key = (connector, scope, "producer_identity", _alias_key(producer, instance_name))
            alias = session.get(SourceAlias, key)
            if alias is None or alias.instance_id != instance.id:
                raise RejectedRow("source_identity_mismatch", "Payload producer does not match this instance")
            match = "registered_primary" if observed == (instance.producer_id, instance.producer_instance) else "approved_alias"
    if registration.status != "active" or instance.status != "active":
        raise RejectedRow("source_inactive", "Source registration or instance is inactive")
    return {
        **registration_record(registration, instance),
        "observed_identity": {"producer_id": producer, "producer_instance": instance_name},
        "matched_by": match, "alias_revision": alias.alias_revision if alias else None,
    }


def fingerprint_source(connector, payload, binding):
    if binding["legacy_identity_key"]:
        return payload
    normalized = dict(payload)
    if connector == "psl":
        normalized["source"] = {**payload["source"], "source_id": binding["producer_id"],
                                "source_instance_id": binding["producer_instance"]}
    elif connector == "otrf_sysmon":
        normalized["Hostname"] = binding["producer_instance"]
    elif connector == "botsv3":
        normalized["producer_id"] = binding["producer_instance"]
    elif connector == "network_sensor":
        normalized["sensor_id"] = binding["producer_instance"]
    elif connector != "lanl_auth":
        normalized["manager"] = {**payload["manager"], "name": binding["producer_instance"]}
    return normalized


def administer_source(session, instance_id, action, *, actor, reason, producer=None, producer_instance=None,
                      assignment_label=None):
    if not actor.strip() or not reason.strip():
        raise RejectedRow("invalid_source_approval", "An operator and approval reason are required")
    _lock_registry(session)
    instance = session.get(RegisteredSourceInstance, instance_id)
    if instance is None:
        return None
    registration = session.get(SourceRegistration, instance.registration_id)
    if action == "alias":
        if (instance.status != "active" or registration.status != "active" or instance.legacy_key
                or (registration.connector in SINGLE_ID_CONNECTORS and producer != producer_instance)):
            raise RejectedRow("invalid_source_alias", "Alias requires an active registered producer")
        alias, created = _reserve_alias(session, registration, instance, producer, producer_instance, actor)
        if created:
            _audit(session, instance, action, actor, reason, {
                "producer_id": producer, "producer_instance": producer_instance,
                "alias_revision": alias.alias_revision, "effective_at": timestamp(alias.effective_at),
            })
    elif action == "assignment-alias":
        if instance.status != "active" or registration.status != "active" or not assignment_label:
            raise RejectedRow("invalid_source_alias", "Assignment alias requires an active source instance and label")
        key = (registration.connector, registration.scope_id, ASSIGNMENT_ALIAS_TYPE,
               _assignment_alias_key(assignment_label))
        existing = session.get(SourceAlias, key)
        if existing is not None:
            if existing.instance_id != instance.id:
                raise RejectedRow("ambiguous_source_alias", "The assignment label is already reserved in this scope")
        else:
            instance.identity_revision += 1
            registration.identity_revision += 1
            seed_assignment_alias(session, registration, instance, assignment_label, actor=actor, reason=reason)
    else:
        transitions = {"pause": "paused", "resume": "active", "retire": "retired"}
        if instance.status == "retired":
            raise RejectedRow("source_inactive", "Retired source identities cannot be reused")
        instance.status = transitions[action]
        instance.identity_revision += 1
        registration.identity_revision += 1
        _audit(session, instance, action, actor, reason, registration_record(registration, instance))
    return registration_record(registration, instance)


def source_audit(session, instance_id):
    if session.get(RegisteredSourceInstance, instance_id) is None:
        return None
    return {"instance_id": str(instance_id), "records": [
        {"at": timestamp(entry.at), "actor": entry.actor, "action": entry.action,
         "reason": entry.reason, "result": entry.result}
        for entry in session.scalars(select(SourceRegistryAudit).where(SourceRegistryAudit.instance_id == instance_id)
                                     .order_by(SourceRegistryAudit.at, SourceRegistryAudit.id))
    ]}


def lock_import_registry(session, *, may_discover):
    _lock_registry(session, read=not may_discover)
