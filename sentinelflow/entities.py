"""Resolve stable entity identities across selected batches of canonical events."""

import json
import re
from collections import defaultdict
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta
from hashlib import sha256
from itertools import pairwise
from pathlib import Path
from urllib.parse import urlsplit
from uuid import NAMESPACE_URL, UUID, uuid5

from sqlalchemy.orm import Session

from sentinelflow.evidence import CanonicalIntegrityError, EvidenceIntegrityError, batch_origins, verified_source_bytes
from sentinelflow.lanl import CONNECTOR as LANL_CONNECTOR, IdentityTarget
from sentinelflow.models import SourceImportBatch

REVIEW_WINDOW = timedelta(seconds=60)
SID = re.compile(r"S-1-[0-9]{1,15}(?:-[0-9]{1,10}){1,15}", re.IGNORECASE)


class ScenarioError(ValueError):
    """The supplied file does not describe an explicit message and URL observation."""


@dataclass(frozen=True)
class Scenario:
    case_id: str
    input_name: str
    message_id: str
    tracking_token_id: str
    url: str
    digest: str
    raw: bytes
    assignment: dict | None
    origin: str | None

    @property
    def evidence_ref(self) -> str:
        return f"scenario:sha256:{self.digest}"


@dataclass(frozen=True)
class LanlScenario:
    case_id: str
    input_name: str
    target: IdentityTarget
    raw: bytes

    @property
    def digest(self) -> str:
        return sha256(self.raw).hexdigest()

    @property
    def evidence_ref(self) -> str:
        return f"scenario:sha256:{self.digest}"


def scenario_summary(scenario: Scenario | LanlScenario | None):
    if scenario is None:
        return None
    summary = {"case_id": scenario.case_id, "input_name": scenario.input_name,
               "evidence_ref": scenario.evidence_ref, "sha256": scenario.digest}
    if isinstance(scenario, LanlScenario):
        summary["identity_target"] = asdict(scenario.target)
    return summary


@dataclass(frozen=True)
class Observation:
    entity_type: str
    native_id: str
    scope: dict[str, str]
    role: str
    account_name: str | None = None
    transport: tuple[str, int] | None = None


def read_scenario(path: Path) -> Scenario | LanlScenario:
    return parse_scenario(path.read_bytes(), path.name)


def parse_scenario(raw: bytes, input_name: str) -> Scenario | LanlScenario:
    payload = None
    try:
        payload = json.loads(raw)
        if isinstance(payload, dict) and payload.get("kind") == "lanl_identity":
            case_id = payload["case_id"]
            if (set(payload) != {"kind", "case_id", "target"} or not isinstance(case_id, str)
                    or not case_id.strip() or len(case_id) > 120 or not case_id.isprintable()):
                raise ValueError("Invalid LANL case ID or scenario fields")
            return LanlScenario(case_id, input_name, IdentityTarget.parse(payload["target"]), raw)
        link = payload["message_link"]
        case_id, message_id = payload["case_id"], link["message_id"]
        link_id, url = link["tracking_token_id"], link["url"]
        if not all(isinstance(value, str) and value.strip() for value in (case_id, message_id, link_id, url)):
            raise ValueError
        parsed = urlsplit(url)
        if (
            parsed.scheme not in {"http", "https"} or not parsed.hostname
            or parsed.username is not None or any(char.isspace() or ord(char) < 32 for char in url)
        ):
            raise ValueError
        # Accessing the port also validates a numeric authority port, when supplied.
        _ = parsed.port
    except (KeyError, TypeError, ValueError, RecursionError) as error:
        if isinstance(payload, dict) and payload.get("kind") == "lanl_identity":
            raise ScenarioError("Invalid scoped LANL identity scenario") from error
        raise ScenarioError("Scenario requires a case ID, a message ID, a link reference and a valid HTTP(S) URL") from error
    assignment = payload.get("assignment")
    return Scenario(
        case_id, input_name, message_id, link_id, url, sha256(raw).hexdigest(), raw,
        assignment if isinstance(assignment, dict) else None, payload.get("origin"),
    )


def _stable_id(kind: str, value: object) -> str:
    encoded = json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"))
    return f"{kind}:{uuid5(NAMESPACE_URL, f'sentinelflow:entities:v1:{kind}:{encoded}')}"


def _scope(payload: dict, identity: dict | None) -> dict[str, str]:
    source = payload["source"]
    scope = {
        "source_type": source["source_type"],
        "source_id": source["source_id"],
        "source_instance_id": source.get("source_instance_id", source["source_id"]),
    }
    if identity and identity.get("ownership") == "registered":
        scope.update(source_id=identity["producer_id"], source_instance_id=identity["instance_id"],
                     source_registration_id=identity["registration_id"], scope_id=identity["scope_id"])
        if identity["tenant"]:
            scope["tenant_id"] = identity["tenant"]
    if "tenant_id" in payload:
        scope["tenant_id"] = payload["tenant_id"]
    return scope


def _psl_observations(attributes: dict, scope: dict[str, str]) -> list[Observation]:
    observations = []
    if "recipient_id" in attributes:
        recipient = attributes["recipient_id"]
        observations.append(Observation("user", recipient, scope, "recipient", account_name=recipient))
    if "message_id" in attributes:
        message_scope = {**scope, "campaign_id": attributes["campaign_id"]}
        observations.append(Observation("email", attributes["message_id"], message_scope, "message"))
    return observations


def _wazuh_observations(
    attributes: dict, scope: dict[str, str], raw: bytes, event_id: str, review: list[dict],
) -> list[Observation]:
    agent = attributes["agent_id"]
    host_scope = {**scope, "agent_id": agent}
    observations = [
        Observation("host", agent, scope, "observer"),
        Observation("process", attributes["process_guid"], host_scope, "process"),
    ]
    for side in ("source", "destination"):
        if f"{side}_ip" in attributes:
            observations.append(Observation(
                "ip", attributes[f"{side}_ip"], host_scope, side,
                transport=(attributes["protocol"], attributes[f"{side}_port"]),
            ))

    data = json.loads(raw)["data"]["win"]["eventdata"]
    account = data.get("user")
    account = account.strip() if isinstance(account, str) and len(account) <= 256 else None
    sid = data.get("userSid")
    if isinstance(sid, str) and SID.fullmatch(sid):
        observations.append(Observation("user", sid.upper(), host_scope, "account", account_name=account))
    elif account:
        review.append({
            "reason": "account_without_stable_id",
            "event_ids": [event_id],
            "account_name": account,
            "scope": host_scope,
        })
    return observations


def _otrf_sysmon_observations(
    attributes: dict, scope: dict[str, str], raw: bytes, event_id: str, review: list[dict],
) -> list[Observation]:
    host_name = attributes["agent_id"]
    host_scope = {**scope, "agent_id": host_name}
    observations = [
        Observation("host", host_name, scope, "observer"),
        Observation("process", attributes["process_guid"], host_scope, "process"),
    ]
    for side in ("source", "destination"):
        if f"{side}_ip" in attributes:
            observations.append(Observation(
                "ip", attributes[f"{side}_ip"], host_scope, side,
                transport=(attributes["protocol"], attributes[f"{side}_port"]),
            ))
    data = json.loads(raw)
    account = data.get("User")
    account = account.strip() if isinstance(account, str) and len(account) <= 256 else None
    sid = data.get("UserID")
    if isinstance(sid, str) and SID.fullmatch(sid):
        observations.append(Observation("user", sid.upper(), host_scope, "account", account_name=account))
    elif account:
        review.append({
            "reason": "account_without_stable_id",
            "event_ids": [event_id],
            "account_name": account,
            "scope": host_scope,
        })
    return observations


def _botsv3_observations(attributes: dict, scope: dict[str, str]) -> list[Observation]:
    if "message_id" in attributes:
        # Message-ID supports a scoped correlation across mail sources, without asserting sender authenticity.
        mail_scope = (
            {"source_type": "botsv3_mail", "scope_id": scope["scope_id"], "tenant_id": scope["tenant_id"]}
            if "scope_id" in scope and "tenant_id" in scope else scope
        )
        message = Observation("email", attributes["message_id"], mail_scope, "message")
        if "recipient_id" in attributes:
            return [message, Observation("user", attributes["recipient_id"], scope, "recipient")]
        return [message, Observation("observer", scope["source_id"], scope, "observer")]
    host_scope = {**scope, "host_id": attributes["host_id"]}
    observations = [
        Observation("host", attributes["host_id"], scope, "observer"),
        Observation("process", attributes["process_id"], host_scope, "process"),
    ]
    if "file_id" in attributes:
        observations.append(Observation("file", attributes["file_id"], host_scope, "file"))
    if "peer_id" in attributes:
        observations.append(Observation("network_peer", attributes["peer_id"], host_scope, "peer"))
    return observations


def _reference(
    observation: Observation, event_id: str, evidence_refs: list[str], entities: dict[str, dict],
) -> dict:
    entity_id = _stable_id(observation.entity_type, [observation.scope, observation.native_id])
    entity = entities.setdefault(entity_id, {
        "entity_id": entity_id,
        "entity_type": observation.entity_type,
        "native_id": observation.native_id,
        "identity_scope": _stable_id("scope", observation.scope),
        "scope": observation.scope,
        "event_ids": set(),
        "evidence_refs": set(),
        "observed_names": set(),
    })
    entity["event_ids"].add(event_id)
    entity["evidence_refs"].update(evidence_refs)
    if observation.account_name:
        entity["observed_names"].add(observation.account_name)
    return {
        "entity_id": entity_id,
        "entity_type": observation.entity_type,
        "identity_scope": entity["identity_scope"],
        "role": observation.role,
    }


def _scenario_observations(
    scenario: Scenario, matches: list[tuple[dict, str]], entities: dict[str, dict], review: list[dict],
) -> None:
    email_ids = sorted({email_id for _, email_id in matches})
    if len(email_ids) != 1:
        review.append({
            "reason": "scenario_link_ambiguous" if email_ids else "scenario_link_unmatched",
            "entity_ids": email_ids,
            "event_ids": sorted(event["event_id"] for event, _ in matches),
            "evidence_refs": [scenario.evidence_ref],
        })
        return
    url = Observation("url", scenario.url, {"case_id": scenario.case_id}, "referenced_url")
    for event, _ in matches:
        event["entities"].append(_reference(url, event["event_id"], [scenario.evidence_ref], entities))


def _review_collisions(entities: dict[str, dict], review: list[dict]) -> None:
    groups = defaultdict(set)
    for entity in entities.values():
        # A sensor records flow participants without asserting an endpoint identity.
        if entity["entity_type"] == "ip" and entity["scope"].get("source_type") != "network_sensor":
            groups["shared_ip", entity["native_id"]].add(entity["entity_id"])
        elif entity["entity_type"] == "user":
            for name in entity["observed_names"]:
                short_name = name.rsplit("\\", 1)[-1].split("@", 1)[0].casefold()
                groups["same_account_name", short_name].add(entity["entity_id"])
    for (reason, value), ids in sorted(groups.items()):
        if len(ids) > 1:
            review.append({"reason": reason, "value": value, "entity_ids": sorted(ids)})


def _review_nearby_events(timeline: list[tuple[datetime, str, str, str]], review: list[dict]) -> None:
    for left, right in pairwise(sorted(timeline)):
        first, first_id, first_scope, first_ref = left
        second, second_id, second_scope, second_ref = right
        if first_scope != second_scope and second - first <= REVIEW_WINDOW:
            review.append({
                "reason": "nearby_cross_source_events",
                "event_ids": [first_id, second_id],
                "evidence_refs": [first_ref, second_ref],
                "seconds_apart": (second - first).total_seconds(),
                "window_seconds": int(REVIEW_WINDOW.total_seconds()),
                "causality_asserted": False,
            })


def resolve_entities(
    session: Session, batch_ids: list[UUID], scenario: Scenario | LanlScenario | None = None,
) -> dict | None:
    batches = [session.get(SourceImportBatch, batch_id) for batch_id in sorted(set(batch_ids))]
    if any(batch is None for batch in batches):
        return None

    entities: dict[str, dict] = {}
    events = []
    endpoints = []
    review = []
    timeline = []
    matches = []
    for batch in batches:
        for canonical, row in batch_origins(session, batch.id):
            event_id = str(canonical.id)
            try:
                raw = verified_source_bytes(session, canonical, row)
            except CanonicalIntegrityError as error:
                review.append({"reason": str(error), "event_ids": [event_id]})
                continue
            except EvidenceIntegrityError:
                review.append({"reason": "unverified_source_evidence", "event_ids": [event_id]})
                continue
            payload = canonical.payload
            attributes, scope = payload["attributes"], _scope(payload, row.source_identity)
            evidence_refs = payload["evidence_refs"]
            occurrence = payload["time"]["event_time"]
            event = {
                "event_id": event_id,
                "event_type": payload["event_type"],
                "occurred_at": occurrence,
                "batch_id": str(batch.id),
                "line": canonical.origin_line_number,
                "evidence_refs": evidence_refs,
                "source_evidence": {
                    "evidence_ref": payload["raw_event"]["raw_event_id"],
                    "sha256": payload["raw_event"]["payload_sha256"].lower(),
                    "input_name": batch.input_name,
                    "connector": batch.connector,
                },
                "entities": [],
            }
            if batch.connector == LANL_CONNECTOR:
                event["dataset_second"] = attributes["dataset_second"]
                event["source_line"] = attributes["source_line"]
                event["matches_identity_target"] = isinstance(scenario, LanlScenario) and scenario.target.matches(attributes)
            events.append(event)

            if batch.connector == "psl":
                observations = _psl_observations(attributes, scope)
            elif batch.connector == "otrf_sysmon":
                observations = _otrf_sysmon_observations(attributes, scope, raw, event_id, review)
            elif batch.connector == "botsv3":
                observations = _botsv3_observations(attributes, scope)
                if "producer_and_splunk_times_differ_over_300s" in payload["normalization"]["warnings"]:
                    review.append({
                        "reason": "botsv3_timestamp_discrepancy",
                        "event_ids": [event_id],
                        "evidence_refs": [event["source_evidence"]["evidence_ref"]],
                    })
            elif batch.connector == LANL_CONNECTOR:
                observations = [
                    Observation(kind, attributes[field], scope, field)
                    for kind, field in (("user", "source_user"), ("user", "destination_user"),
                                        ("host", "source_host"), ("host", "destination_host"))
                    if attributes[field] is not None
                ]
            elif batch.connector == "network_sensor":
                observations = [
                    Observation("ip", attributes[f"{side}_ip"], scope, side,
                                transport=(attributes["protocol"], attributes[f"{side}_port"]))
                    for side in ("source", "destination")
                ]
            else:
                observations = _wazuh_observations(attributes, scope, raw, event_id, review)

            for observation in observations:
                reference = _reference(observation, event_id, evidence_refs, entities)
                event["entities"].append(reference)
                if observation.transport is not None:
                    protocol, port = observation.transport
                    endpoints.append({
                        "event_id": event_id,
                        "address_id": reference["entity_id"],
                        "endpoint_id": _stable_id("endpoint", [reference["entity_id"], protocol, port]),
                        "address": observation.native_id,
                        "role": observation.role,
                        "protocol": protocol,
                        "port": port,
                    })
                if (
                    isinstance(scenario, Scenario) and observation.entity_type == "email"
                    and observation.native_id == scenario.message_id
                    and attributes.get("tracking_token_id") == scenario.tracking_token_id
                ):
                    matches.append((event, reference["entity_id"]))

            if occurrence is not None:
                timeline.append((
                    datetime.fromisoformat(occurrence), event_id, _stable_id("scope", scope),
                    event["source_evidence"]["evidence_ref"],
                ))

    if isinstance(scenario, Scenario):
        _scenario_observations(scenario, matches, entities, review)
    _review_collisions(entities, review)
    _review_nearby_events(timeline, review)

    for entity in entities.values():
        for name in ("event_ids", "evidence_refs", "observed_names"):
            entity[name] = sorted(entity[name])
    return {
        "batch_ids": [str(batch.id) for batch in batches],
        "scenario": scenario_summary(scenario),
        "entities": sorted(entities.values(), key=lambda entity: entity["entity_id"]),
        "events": events,
        "network_endpoints": endpoints,
        "review": review,
    }
