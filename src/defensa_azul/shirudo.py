"""Normalize Shirudo OTLP log exports into Defensa observations.

This adapter reads the documented OTLP/HTTP JSON log envelope. It does not
install upatches, verify TPM quotes, classify an attack, or request a block.
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from typing import Any

from .models import AuditEvent


SUPPORTED_MAPS = frozenset({"exec", "net", "socket", "listen", "watch", "dns", "priv", "file"})


def _attributes(items: object) -> dict[str, Any]:
    if not isinstance(items, list):
        return {}
    return {
        str(item["key"]): _value(item.get("value"))
        for item in items
        if isinstance(item, dict) and isinstance(item.get("key"), str)
    }


def _value(value: object) -> Any:
    if not isinstance(value, dict):
        return None
    for key in ("stringValue", "intValue", "doubleValue", "boolValue", "bytesValue"):
        if key in value:
            return value[key]
    if isinstance(value.get("arrayValue"), dict):
        return [_value(item) for item in value["arrayValue"].get("values", [])]
    if isinstance(value.get("kvlistValue"), dict):
        return _attributes(value["kvlistValue"].get("values", []))
    return None


def _utc_time(value: object) -> str | None:
    if value is None or value == "":
        return None
    try:
        if isinstance(value, (int, float)) or (isinstance(value, str) and value.isdigit()):
            number = int(value)
            seconds = number / 1_000_000_000 if number > 100_000_000_000_000 else number
            parsed = datetime.fromtimestamp(seconds, UTC)
        else:
            parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                return None
            parsed = parsed.astimezone(UTC)
        return parsed.isoformat(timespec="microseconds").replace("+00:00", "Z")
    except (OverflowError, OSError, TypeError, ValueError):
        return None


def _stable_id(*parts: object) -> str:
    canonical = json.dumps(parts, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return "src-shirudo-" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def normalize_shirudo_otlp(
    document: dict[str, Any], run_id: str, target_map: dict[str, str]
) -> list[dict[str, Any]]:
    """Return one status or map-record observation per scoped Shirudo log.

    Hosts absent from ``target_map`` are ignored. The map record is retained
    verbatim for later research; its values are observations, not proof of a
    successful syscall, network transfer, or verified Shirudo attestation.
    """

    observations: list[dict[str, Any]] = []
    resource_logs = document.get("resourceLogs")
    if not isinstance(resource_logs, list):
        raise ValueError("expected OTLP resourceLogs array")

    for resource_log in resource_logs:
        if not isinstance(resource_log, dict):
            continue
        resource = resource_log.get("resource", {})
        resource_attrs = _attributes(resource.get("attributes")) if isinstance(resource, dict) else {}
        if resource_attrs.get("service.name") != "shirudo":
            continue
        host = str(resource_attrs.get("host.name") or "")
        target_id = target_map.get(host)
        if not host or not target_id:
            continue
        scope_logs = resource_log.get("scopeLogs")
        if not isinstance(scope_logs, list):
            continue
        for scope_log in scope_logs:
            if not isinstance(scope_log, dict):
                continue
            log_records = scope_log.get("logRecords")
            if not isinstance(log_records, list):
                continue
            for log in log_records:
                if not isinstance(log, dict):
                    continue
                event_name = log.get("eventName")
                log_attrs = _attributes(log.get("attributes"))
                body = _value(log.get("body"))
                if isinstance(body, str):
                    try:
                        decoded = json.loads(body)
                    except json.JSONDecodeError:
                        continue
                else:
                    decoded = body
                export_time = _utc_time(log.get("timeUnixNano"))
                if not export_time:
                    continue

                if event_name == "shirudo.keepalive" and isinstance(body, str) and isinstance(decoded, dict):
                    source_id = _stable_id(host, event_name, log.get("timeUnixNano"), body)
                    event = AuditEvent(
                        event_type="defense.observation.shirudo_status",
                        actor={"type": "sensor", "id": "shirudo"},
                        payload={
                            "host": host,
                            "verdict": decoded.get("verdict"),
                            "boot_id": decoded.get("boot_id"),
                            "quoted_body": body,
                            "quote": log_attrs.get("shirudo.quote"),
                            "attestation_verified": False,
                        },
                        run_id=run_id,
                        target_id=target_id,
                        evidence_ids=[source_id],
                        time=export_time,
                        observed_time=export_time,
                    ).to_dict()
                    event["event_id"] = source_id
                    observations.append(event)
                    continue

                if event_name != "shirudo.bpf.map.snapshot" or not isinstance(decoded, dict):
                    continue
                if log_attrs.get("shirudo.upatch.name") != "kernel-obs":
                    continue
                map_name = log_attrs.get("shirudo.map.name")
                if map_name not in SUPPORTED_MAPS:
                    continue
                if log_attrs.get("shirudo.map.truncated") is not False:
                    source_id = _stable_id(host, map_name, log.get("timeUnixNano"), "incomplete")
                    event = AuditEvent(
                        event_type="defense.observation.shirudo_export_gap",
                        actor={"type": "sensor", "id": "shirudo.kernel-obs"},
                        payload={
                            "host": host,
                            "map_name": map_name,
                            "reason": "truncated_or_unconfirmed_snapshot",
                            "source_attributes": log_attrs,
                            "export_time": export_time,
                        },
                        run_id=run_id,
                        target_id=target_id,
                        evidence_ids=[source_id],
                        time=export_time,
                        observed_time=export_time,
                    ).to_dict()
                    event["event_id"] = source_id
                    observations.append(event)
                    continue
                records = decoded.get("records")
                if not isinstance(records, list):
                    continue
                if len(records) > 50_000:
                    raise ValueError("Shirudo map snapshot exceeds 50,000 records")
                for index, record in enumerate(records):
                    if not isinstance(record, dict):
                        continue
                    first_seen = None
                    for key in ("first_seen", "first_seen_ns", "first"):
                        first_seen = _utc_time(record.get(key))
                        if first_seen:
                            break
                    observed_time = first_seen or export_time
                    source_id = _stable_id(host, map_name, log.get("timeUnixNano"), index, record)
                    event = AuditEvent(
                        event_type="defense.observation.shirudo_map",
                        actor={"type": "sensor", "id": "shirudo.kernel-obs"},
                        payload={
                            "host": host,
                            "map_name": map_name,
                            "upatch": "kernel-obs",
                            "record": record,
                            "snapshot_metadata": {key: value for key, value in decoded.items() if key != "records"},
                            "source_attributes": log_attrs,
                            "export_time": export_time,
                            "record_time_source": "first_seen" if first_seen else "snapshot",
                            "map_truncated": False,
                            "attestation_verified": False,
                        },
                        run_id=run_id,
                        target_id=target_id,
                        evidence_ids=[source_id],
                        time=observed_time,
                        observed_time=observed_time,
                    ).to_dict()
                    event["event_id"] = source_id
                    observations.append(event)
    return observations
