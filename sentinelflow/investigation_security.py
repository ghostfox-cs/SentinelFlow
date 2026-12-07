"""Authentication, case authorization and access audit for investigation routes."""

import hmac
import json
import math
import os
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path
from threading import Lock
from time import monotonic
from uuid import UUID, uuid4

from sqlalchemy.exc import SQLAlchemyError
from starlette.concurrency import run_in_threadpool
from starlette.responses import JSONResponse

from sentinelflow.models import InvestigationAudit

CASES_PATH = "/api/v1/cases"
REVIEWS_PATH = "/api/v1/reviews"
RESPONSE_HEADERS = {"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"}
UUID_PATTERN = r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}"
EVIDENCE_PATTERN = rf"(?:{UUID_PATTERN}:[1-9][0-9]{{0,9}}|scenario:sha256:[0-9a-f]{{64}})"
ACCOUNT = re.compile(r"[A-Za-z0-9_-]{1,64}")
TOKEN = re.compile(r"([A-Za-z0-9_-]{1,64})\.([A-Za-z0-9_-]{43,128})")
DUMMY_SALT = b"\x00" * 16
DUMMY_DIGEST = "0" * 64
ACTIONS = {"investigation:read", "evidence:raw"}
ROLE_ACTIONS = {
    "viewer": frozenset({"investigation:read"}),
    "analyst": frozenset({"investigation:read", "review:submit"}),
    "compliance_reviewer": frozenset({"investigation:read", "review:decide"}),
    "case_admin": frozenset({"investigation:read", "review:submit", "review:decide"}),
}
MAX_ADDRESS_BUCKETS = 4096


@dataclass(frozen=True)
class Principal:
    name: str
    actions: frozenset[str]
    case_ids: frozenset[str]
    snapshot_ids: frozenset[UUID]
    all_cases: bool
    role: str = "viewer"

    def allows(self, snapshot_id, case_id):
        return self.all_cases or snapshot_id in self.snapshot_ids or case_id in self.case_ids


@dataclass(frozen=True)
class Account:
    principal: Principal
    verifiers: tuple[tuple[bytes, str], ...]


def secret_digest(salt, secret):
    return sha256(b"sentinelflow:investigation-token:1\n" + salt + secret.encode("ascii")).hexdigest()


def _list_of_strings(value):
    if not isinstance(value, list) or any(not isinstance(item, str) for item in value):
        raise ValueError("expected a list of strings")
    if len(set(value)) != len(value):
        raise ValueError("duplicate grant")
    return frozenset(value)


def _account(name, data):
    required = {"actions", "case_ids", "snapshot_ids", "all_cases", "verifiers"}
    if (not ACCOUNT.fullmatch(name) or not isinstance(data, dict)
            or set(data) - {"role"} != required):
        raise ValueError("invalid account fields")
    role = data.get("role", "viewer")
    if not isinstance(role, str) or role not in ROLE_ACTIONS:
        raise ValueError("invalid account role")
    actions = _list_of_strings(data["actions"])
    allowed_cases = _list_of_strings(data["case_ids"])
    snapshot_ids = frozenset(UUID(item) for item in _list_of_strings(data["snapshot_ids"]))
    all_cases = data["all_cases"]
    if (not actions or not actions <= ACTIONS or "investigation:read" not in actions
            or type(all_cases) is not bool
            or (role == "case_admin" and all_cases)
            or any(not case.strip() or len(case) > 256 for case in allowed_cases)
            or not (all_cases or allowed_cases or snapshot_ids)
            or not isinstance(data["verifiers"], list) or not 1 <= len(data["verifiers"]) <= 4):
        raise ValueError("invalid grants or verifiers")
    verifiers = []
    for verifier in data["verifiers"]:
        if (not isinstance(verifier, dict) or set(verifier) != {"salt", "sha256"}
                or not re.fullmatch(r"[a-f0-9]{32}", verifier["salt"])
                or not re.fullmatch(r"[a-f0-9]{64}", verifier["sha256"])):
            raise ValueError("invalid verifier")
        verifiers.append((bytes.fromhex(verifier["salt"]), verifier["sha256"]))
    return Account(Principal(name, actions | ROLE_ACTIONS[role], allowed_cases, snapshot_ids, all_cases, role), tuple(verifiers))


def _reject_duplicate_keys(items):
    value = {}
    for key, item in items:
        if key in value:
            raise ValueError("duplicate configuration key")
        value[key] = item
    return value


def configured_accounts():
    mode = os.environ.get("SENTINELFLOW_API_MODE", "local")
    if mode == "local":
        return None
    if mode != "controlled":
        raise RuntimeError("SENTINELFLOW_API_MODE must be local or controlled")
    path = os.environ.get("SENTINELFLOW_API_ACCOUNTS_FILE")
    try:
        if not path:
            raise ValueError("missing accounts file")
        data = json.loads(Path(path).read_bytes(), object_pairs_hook=_reject_duplicate_keys)
        if (not isinstance(data, dict) or set(data) != {"schema_version", "accounts"}
                or data["schema_version"] != "1.0.0"
                or not isinstance(data["accounts"], dict) or not data["accounts"]):
            raise ValueError("invalid accounts document")
        return {name: _account(name, entry) for name, entry in data["accounts"].items()}
    except (OSError, KeyError, TypeError, ValueError, RecursionError):
        raise RuntimeError("Controlled investigation requires a valid account verifier file") from None


class FixedWindow:
    def __init__(self, clock=monotonic):
        self.clock = clock
        self._window = None
        self._counts = {}
        self._lock = Lock()

    def consume(self, key, quota, *, addresses=False):
        with self._lock:
            now = self.clock()
            window = math.floor(now / 60)
            if window != self._window:
                self._window = window
                self._counts.clear()
            if addresses and key not in self._counts and len(self._counts) >= MAX_ADDRESS_BUCKETS:
                key = "address-overflow"
            count = self._counts.get(key, 0)
            if count >= quota:
                return max(1, math.ceil((window + 1) * 60 - now))
            self._counts[key] = count + 1
            return None


def _error(status, detail, request_id, **headers):
    return JSONResponse({"detail": detail}, status_code=status,
                        headers={**RESPONSE_HEADERS, "X-Request-ID": str(request_id), **headers})


def _target(path, prefix):
    suffix = path.removeprefix(prefix).lower().rstrip("/")
    if prefix == REVIEWS_PATH:
        review = re.fullmatch(rf"/({UUID_PATTERN})(?:/{UUID_PATTERN}/decision)?", suffix)
        return (UUID(review[1]), None) if review else (None, None)
    match = re.fullmatch(
        rf"/({UUID_PATTERN})(?:/evidence/({EVIDENCE_PATTERN})(?:/raw)?|/timeline|/graph|/hypotheses|/claims|/sufficiency|/package|/analysis|/report)?",
        suffix,
    )
    return (UUID(match[1]), match[2]) if match else (None, None)


class InvestigationSecurity:
    def __init__(self, accounts, sessions, *, clock=monotonic):
        self.accounts = accounts
        self.sessions = sessions
        self.identity_limits = FixedWindow(clock)
        self.address_limits = FixedWindow(clock)

    def _principal(self, request):
        headers = request.headers.getlist("authorization")
        if len(headers) != 1:
            return None
        scheme, _, value = headers[0].partition(" ")
        parsed = TOKEN.fullmatch(value) if scheme.lower() == "bearer" else None
        if parsed is None:
            return None
        name, secret = parsed.groups()
        account = self.accounts.get(name)
        pairs = account.verifiers if account else ((DUMMY_SALT, DUMMY_DIGEST),)
        matched = sum(hmac.compare_digest(secret_digest(salt, secret), digest) for salt, digest in pairs)
        return account.principal if matched and account else None

    def _write_audit(self, request_id, principal, action, snapshot_id, evidence_ref, status_code, result):
        with self.sessions.begin() as session:
            session.add(InvestigationAudit(
                request_id=request_id, at=datetime.now(UTC), actor=principal.name if principal else "anonymous",
                action=action, snapshot_id=snapshot_id, evidence_ref=evidence_ref,
                status_code=status_code, result=result,
            ))

    async def middleware(self, request, call_next):
        path = request.url.path
        prefix = next((root for root in (CASES_PATH, REVIEWS_PATH) if path == root or path.startswith(f"{root}/")), None)
        if prefix is None:
            return await call_next(request)
        request_id = uuid4()
        request.state.investigation_request_id = str(request_id)
        principal = None
        raw = prefix == CASES_PATH and path.rstrip("/").endswith("/raw")
        action = "evidence:raw" if raw else "investigation:read"
        if prefix == REVIEWS_PATH and request.method == "POST":
            action = "review:decide" if path.rstrip("/").endswith("/decision") else "review:submit"
        denial = None
        if self.accounts is not None:
            principal = self._principal(request)
            if principal is None:
                address = request.client.host if request.client else "unknown"
                retry = self.address_limits.consume(address, 20, addresses=True)
                if retry:
                    denial = _error(429, "Rate limit exceeded", request_id, **{"Retry-After": str(retry)})
                else:
                    denial = _error(401, "Authentication required", request_id, **{"WWW-Authenticate": "Bearer"})
            else:
                retry = self.identity_limits.consume((principal.name, action), 10 if raw else 60)
                if retry:
                    denial = _error(429, "Rate limit exceeded", request_id, **{"Retry-After": str(retry)})
                elif action not in principal.actions:
                    denial = _error(403, "Insufficient permission", request_id)
        request.state.investigation_principal = principal
        try:
            response = denial if denial is not None else await call_next(request)
        except SQLAlchemyError:
            response = _error(503, "Investigation storage unavailable", request_id)
        response.headers.update(RESPONSE_HEADERS)
        response.headers["X-Request-ID"] = str(request_id)

        if self.accounts is not None:
            snapshot_id, ref = _target(path, prefix)
            result = getattr(request.state, "investigation_reason", None)
            if result is None:
                result = {
                    200: "allowed", 201: "allowed", 401: "authentication_failed", 403: "forbidden", 404: "not_found",
                    409: "integrity_unavailable", 422: "invalid_request", 429: "rate_limited",
                    503: "storage_unavailable",
                }.get(response.status_code, "http_result")
            try:
                await run_in_threadpool(self._write_audit, request_id, principal, action, snapshot_id, ref,
                                        response.status_code, result)
            except SQLAlchemyError:
                return _error(503, "Investigation audit unavailable", request_id)
        return response
