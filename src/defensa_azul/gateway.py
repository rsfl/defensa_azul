from __future__ import annotations

import hmac
import json
import os
import threading
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from .actions import pending_action_events
from .discovery import DISCOVERY_TYPE, candidate_event, validate_discovery
from .cis_local import index_path, load_index
from .event_store import JsonlEventStore
from .integrations import redact
from .models import ActionProposal, AuditEvent
from .policy import SafetyGate
from .range_sensors import (
    normalize_range_linux_auth,
    normalize_range_nginx,
    normalize_range_zeek_conn,
)
from .reporting import build_report
from .sensors import NORMALIZERS
from .shirudo_php_denial import normalize_php_upload_denial
from .zeek_http import normalize_zeek_http


MAX_BODY_BYTES = 1_048_576
ENDPOINT_EVENT_TYPES = frozenset({
    "defense.endpoint.heartbeat", "defense.endpoint.windows_event",
    "defense.endpoint.linux_event", DISCOVERY_TYPE,
    "defense.action.result", "defense.rollback",
})
_cache_init_lock = threading.Lock()


class GatewayHandler(BaseHTTPRequestHandler):
    server_version = "DefensaGateway/0.1"

    @property
    def event_store(self) -> JsonlEventStore:
        return self.server.event_store  # type: ignore[attr-defined]

    @property
    def policy_path(self) -> Path:
        return self.server.policy_path  # type: ignore[attr-defined]

    @property
    def bearer_token(self) -> str:
        return self.server.bearer_token  # type: ignore[attr-defined]

    def _append_unique(self, event: dict[str, Any]) -> tuple[bool, dict[str, Any]]:
        # The endpoint may retry after an HTTP timeout. Cache IDs once instead
        # of rescanning the growing audit chain for every forwarded event.
        if not hasattr(self.server, "event_ids_lock"):
            with _cache_init_lock:
                if not hasattr(self.server, "event_ids_lock"):
                    self.server.event_ids = self.event_store.event_ids()  # type: ignore[attr-defined]
                    self.server.event_ids_lock = threading.Lock()  # type: ignore[attr-defined]
        with self.server.event_ids_lock:  # type: ignore[attr-defined]
            event_id = event["event_id"]
            if event_id in self.server.event_ids:  # type: ignore[attr-defined]
                return False, {"status": "duplicate", "event_id": event_id}
            appended = self.event_store.append(event)
            self.server.event_ids.add(event_id)  # type: ignore[attr-defined]
            return True, appended

    def _append_unique_many(self, events: list[dict[str, Any]]) -> int:
        # Initialize the same ID cache used by single-event ingestion.
        if not hasattr(self.server, "event_ids_lock"):
            with _cache_init_lock:
                if not hasattr(self.server, "event_ids_lock"):
                    self.server.event_ids = self.event_store.event_ids()  # type: ignore[attr-defined]
                    self.server.event_ids_lock = threading.Lock()  # type: ignore[attr-defined]
        with self.server.event_ids_lock:  # type: ignore[attr-defined]
            fresh = []
            fresh_ids = set()
            for event in events:
                event_id = event["event_id"]
                if event_id not in self.server.event_ids and event_id not in fresh_ids:  # type: ignore[attr-defined]
                    fresh.append(event)
                    fresh_ids.add(event_id)
            if fresh:
                self.event_store.append_many(fresh)
                self.server.event_ids.update(fresh_ids)  # type: ignore[attr-defined]
            return len(fresh)

    def _reply(self, status: HTTPStatus, body: dict[str, Any]) -> None:
        encoded = json.dumps(body, sort_keys=True).encode("utf-8")
        self.send_response(status.value)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(encoded)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(encoded)

    def _identity(self) -> tuple[str, str | None] | None:
        supplied = self.headers.get("Authorization", "")
        operator = self.bearer_token
        if operator and hmac.compare_digest(supplied, f"Bearer {operator}"):
            return "operator", None
        for target_id, token in getattr(self.server, "endpoint_tokens", {}).items():
            if hmac.compare_digest(supplied, f"Bearer {token}"):
                return "endpoint", target_id
        endpoint = getattr(self.server, "endpoint_token", "")
        if endpoint and hmac.compare_digest(supplied, f"Bearer {endpoint}"):
            return "endpoint", None
        return None

    def _role(self) -> str | None:
        identity = self._identity()
        return identity[0] if identity else None

    def _target_allowed(self, target_id: str | None) -> bool:
        identity = self._identity()
        if identity and identity[0] == "endpoint" and identity[1] is not None and identity[1] != target_id:
            self._reply(HTTPStatus.FORBIDDEN, {"error": "endpoint target mismatch"})
            return False
        return True

    def _require_role(self, *roles: str) -> bool:
        role = self._role()
        if role in roles:
            return True
        self._reply(HTTPStatus.FORBIDDEN if role else HTTPStatus.UNAUTHORIZED,
                    {"error": "forbidden" if role else "unauthorized"})
        return False

    def _body(self, *, allow_list: bool = False) -> dict[str, Any] | list[dict[str, Any]]:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError as exc:
            raise ValueError("invalid content length") from exc
        if length <= 0 or length > MAX_BODY_BYTES:
            raise ValueError("body must be between 1 byte and 1 MiB")
        try:
            value = json.loads(self.rfile.read(length))
        except json.JSONDecodeError as exc:
            raise ValueError("body is not valid JSON") from exc
        if allow_list and isinstance(value, list):
            if not 1 <= len(value) <= 200 or not all(isinstance(item, dict) for item in value):
                raise ValueError("batch must contain 1-200 JSON objects")
            return value
        if not isinstance(value, dict):
            raise ValueError("body must be a JSON object")
        return value

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path == "/health":
            self._reply(HTTPStatus.OK, {"healthy": True, "service": "defensa-gateway"})
            return
        if not self._require_role("operator", "endpoint"):
            return
        if self._role() == "endpoint" and parsed.path != "/v1/actions":
            self._reply(HTTPStatus.FORBIDDEN, {"error": "forbidden"})
            return
        if parsed.path == "/v1/report":
            run_id = parse_qs(parsed.query).get("run_id", [None])[0]
            if not run_id:
                self._reply(HTTPStatus.BAD_REQUEST, {"error": "run_id is required"})
                return
            self._reply(HTTPStatus.OK, build_report(self.event_store.read(), run_id))
            return
        if parsed.path == "/v1/events":
            run_id = parse_qs(parsed.query).get("run_id", [None])[0]
            events = list(self.event_store.read())
            if run_id:
                events = [event for event in events if event.get("run_id") == run_id]
            self._reply(HTTPStatus.OK, {"events": events})
            return
        if parsed.path == "/v1/actions":
            query = parse_qs(parsed.query)
            run_id = query.get("run_id", [None])[0]
            target_id = query.get("target_id", [None])[0]
            action_type = query.get("action_type", [None])[0]
            if not run_id or not target_id:
                self._reply(HTTPStatus.BAD_REQUEST, {"error": "run_id and target_id are required"})
                return
            if not self._target_allowed(target_id):
                return
            # Actions expire quickly; loading the entire audit history on each
            # endpoint poll can make a valid block arrive after its deadline.
            latest = self.event_store.latest_sequence()
            events = [
                event
                for event in self.event_store.read_run(
                    run_id, after_sequence=max(0, latest - 10000)
                )
                if event.get("target_id") == target_id
            ]
            self._reply(HTTPStatus.OK, {"events": pending_action_events(events, action_type)})
            return
        self._reply(HTTPStatus.NOT_FOUND, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        if not self._require_role("operator", "endpoint"):
            return
        try:
            parsed = urlparse(self.path)
            batch_routes = {
                "/v1/sensors/zeek-http",
                "/v1/sensors/range-zeek-conn",
                "/v1/sensors/range-nginx-access",
                "/v1/sensors/range-linux-auth",
            }
            body = self._body(allow_list=parsed.path in batch_routes)
            if parsed.path in batch_routes - {"/v1/sensors/zeek-http"}:
                if not self._require_role("operator"):
                    return
                query = parse_qs(parsed.query)
                run_id = query.get("run_id", [""])[0]
                target_id = query.get("target_id", [""])[0]
                if not run_id or not target_id:
                    raise ValueError("run_id and target_id are required")
                if parsed.path == "/v1/sensors/range-zeek-conn":
                    target_ip = query.get("target_ip", [""])[0]
                    if target_ip != {
                        "linux-server01": os.environ.get("DEFENSA_RANGE_LINUX_IP", ""),
                        "nginx-server01": os.environ.get("DEFENSA_RANGE_NGINX_IP", ""),
                    }.get(target_id):
                        raise ValueError("target_ip does not match the declared range target")
                    normalizer = lambda item: normalize_range_zeek_conn(
                        item, run_id, target_ip=target_ip, target_id=target_id
                    )
                elif parsed.path == "/v1/sensors/range-nginx-access":
                    normalizer = lambda item: normalize_range_nginx(item, run_id, target_id=target_id)
                else:
                    normalizer = lambda item: normalize_range_linux_auth(item, run_id, target_id=target_id)
                records = body if isinstance(body, list) else [body]
                events = [normalizer(item) for item in records]
                if any(event is None for event in events):
                    raise ValueError("invalid or out-of-scope range sensor record")
                if isinstance(body, list):
                    created_count = self._append_unique_many([redact(event) for event in events])
                    self._reply(
                        HTTPStatus.CREATED if created_count else HTTPStatus.OK,
                        {"created": created_count, "duplicates": len(events) - created_count},
                    )
                else:
                    created, result = self._append_unique(redact(events[0]))
                    self._reply(HTTPStatus.CREATED if created else HTTPStatus.OK, result)
                return
            if parsed.path == "/v1/sensors/zeek-http":
                if not self._require_role("operator"):
                    return
                query = parse_qs(parsed.query)
                run_id = query.get("run_id", [""])[0]
                target_ip = query.get("target_ip", [""])[0]
                target_id = query.get("target_id", [""])[0]
                if not run_id or not target_ip or not target_id:
                    raise ValueError("run_id, target_ip, and target_id are required")
                records = body if isinstance(body, list) else [body]
                events = [normalize_zeek_http(record, run_id, target_ip=target_ip, target_id=target_id)
                          for record in records]
                if any(event is None for event in events):
                    raise ValueError("Zeek HTTP record is missing a UID, timestamp, or scoped destination")
                if isinstance(body, list):
                    created_count = self._append_unique_many([redact(event) for event in events])
                    self._reply(HTTPStatus.CREATED if created_count else HTTPStatus.OK,
                                {"created": created_count, "duplicates": len(events) - created_count})
                else:
                    created, result = self._append_unique(redact(events[0]))
                    self._reply(HTTPStatus.CREATED if created else HTTPStatus.OK, result)
                return
            if parsed.path == "/v1/sensors/shirudo-php-denial":
                if not self._require_role("operator"):
                    return
                query = parse_qs(parsed.query)
                run_id = query.get("run_id", [""])[0]
                target_id = query.get("target_id", [""])[0]
                if not run_id or not target_id:
                    raise ValueError("run_id and target_id are required")
                event = normalize_php_upload_denial(body, run_id, target_id)
                if event is None:
                    raise ValueError("no scoped PHP EACCES denial in evidence")
                created, result = self._append_unique(redact(event))
                self._reply(HTTPStatus.CREATED if created else HTTPStatus.OK, result)
                return
            if parsed.path.startswith("/v1/sensors/"):
                sensor = parsed.path.rsplit("/", 1)[-1]
                run_id = parse_qs(parsed.query).get("run_id", [None])[0]
                if sensor not in NORMALIZERS or not run_id:
                    self._reply(HTTPStatus.BAD_REQUEST, {"error": "valid sensor and run_id are required"})
                    return
                event = redact(NORMALIZERS[sensor](body, run_id))
                if not self._target_allowed(event.get("target_id")):
                    return
                created, result = self._append_unique(event)
                self._reply(HTTPStatus.CREATED if created else HTTPStatus.OK, result)
                return
            if self.path == "/v1/events":
                if body.get("event_type") not in ENDPOINT_EVENT_TYPES:
                    self._reply(HTTPStatus.FORBIDDEN, {"error": "event type is reserved"})
                    return
                if not self._target_allowed(body.get("target_id")):
                    return
                if body.get("event_type") == DISCOVERY_TYPE:
                    validate_discovery(body)
                normalized = redact(AuditEvent(**body).to_dict())
                created, result = self._append_unique(normalized)
                if body.get("event_type") == DISCOVERY_TYPE:
                    self._append_unique(candidate_event(
                        normalized, load_index(index_path(self.event_store.path))))
                self._reply(HTTPStatus.CREATED if created else HTTPStatus.OK, result)
                return
            if self.path == "/v1/proposals":
                if not self._require_role("operator"):
                    return
                proposal = ActionProposal.from_dict(body)
                proposal_event = AuditEvent(
                    event_type="defense.proposal",
                    actor={"type": "agent", "id": "remote-planner"},
                    payload=proposal.to_dict(),
                    run_id=proposal.run_id,
                    target_id=proposal.target_id,
                    incident_id=proposal.incident_id,
                    evidence_ids=proposal.evidence_ids,
                    confidence=proposal.confidence,
                )
                self.event_store.append(proposal_event.to_dict())
                decision = SafetyGate.from_file(self.policy_path).evaluate(proposal)
                decision_event = AuditEvent(
                    event_type="defense.decision",
                    actor={"type": "policy-gate", "id": "safety-gate"},
                    payload={"proposal_id": proposal.proposal_id, **decision.to_dict()},
                    run_id=proposal.run_id,
                    target_id=proposal.target_id,
                    incident_id=proposal.incident_id,
                    evidence_ids=proposal.evidence_ids,
                )
                appended = self.event_store.append(decision_event.to_dict())
                self._reply(HTTPStatus.CREATED, appended)
                return
            self._reply(HTTPStatus.NOT_FOUND, {"error": "not found"})
        except (TypeError, ValueError, KeyError) as exc:
            self._reply(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
        except OSError:
            self._reply(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "event store unavailable"})

    def log_message(self, format: str, *args: Any) -> None:
        # Avoid emitting bearer headers or bodies. Standard access line only.
        super().log_message(format, *args)


def main() -> None:
    host = os.environ.get("DEFENSA_GATEWAY_HOST", "127.0.0.1")
    port = int(os.environ.get("DEFENSA_GATEWAY_PORT", "8080"))
    token = os.environ.get("DEFENSA_GATEWAY_TOKEN", "")
    if not token:
        raise SystemExit("DEFENSA_GATEWAY_TOKEN is required")
    endpoint_token = os.environ.get("DEFENSA_ENDPOINT_TOKEN", "")
    tokens_file = os.environ.get("DEFENSA_ENDPOINT_TOKENS_FILE", "")
    endpoint_tokens = {}
    if tokens_file:
        endpoint_tokens = json.loads(Path(tokens_file).read_text(encoding="utf-8"))
        if not isinstance(endpoint_tokens, dict) or not endpoint_tokens or any(
            not isinstance(target, str) or not target or
            not isinstance(secret, str) or len(secret) < 32
            for target, secret in endpoint_tokens.items()
        ):
            raise SystemExit("endpoint token file must map target IDs to tokens of at least 32 characters")
        if len(set(endpoint_tokens.values())) != len(endpoint_tokens):
            raise SystemExit("endpoint tokens must be unique")
        endpoint_token = ""  # Target-bound mode disables the shared credential.
    if not endpoint_token and not endpoint_tokens:
        raise SystemExit("set DEFENSA_ENDPOINT_TOKEN or DEFENSA_ENDPOINT_TOKENS_FILE")
    if any(hmac.compare_digest(token, secret) for secret in [endpoint_token, *endpoint_tokens.values()] if secret):
        raise SystemExit("endpoint and operator tokens must differ")
    event_store = JsonlEventStore(os.environ.get("DEFENSA_EVENT_STORE", "data/events.jsonl"))
    # Readiness must include the deduplication index. A lazy cold scan can
    # otherwise hold the first live sensor request for many seconds.
    event_ids = event_store.event_ids()
    server = ThreadingHTTPServer((host, port), GatewayHandler)
    server.event_store = event_store
    server.event_ids = event_ids
    server.event_ids_lock = threading.Lock()
    server.policy_path = Path(os.environ.get("DEFENSA_POLICY", "policies/global.json"))
    server.bearer_token = token
    server.endpoint_token = endpoint_token
    server.endpoint_tokens = endpoint_tokens
    server.serve_forever()


if __name__ == "__main__":
    main()
