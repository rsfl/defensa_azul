"""Normalize scoped Zeek HTTP JSON records without claiming exploit success."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime
from typing import Any

from .models import AuditEvent


def normalize_zeek_http(
    record: dict[str, Any], run_id: str, *, target_ip: str, target_id: str
) -> dict[str, Any] | None:
    """Return an HTTP observation only for the explicitly scoped destination."""
    if record.get("id.resp_h") != target_ip or not record.get("uid"):
        return None
    timestamp = record.get("ts")
    try:
        parsed = datetime.fromisoformat(str(timestamp).replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    raw = json.dumps([run_id, target_ip, record], sort_keys=True, separators=(",", ":"))
    source_id = "src-zeek-http-" + hashlib.sha256(raw.encode("utf-8")).hexdigest()
    payload = {
        "source_ip": record.get("id.orig_h"),
        "destination_ip": target_ip,
        "method": record.get("method"),
        "path": str(record.get("uri") or "")[:2048],
        "status": record.get("status_code"),
        "host": record.get("host"),
        "user_agent": record.get("user_agent"),
        "zeek_uid": record["uid"],
        "orig_filenames": record.get("orig_filenames") or [],
        "orig_mime_types": record.get("orig_mime_types") or [],
    }
    event = AuditEvent(
        event_type="defense.observation.http",
        actor={"type": "sensor", "id": "zeek-http"},
        payload=payload,
        run_id=run_id,
        target_id=target_id,
        evidence_ids=[source_id],
        time=str(timestamp),
        observed_time=str(timestamp),
    ).to_dict()
    event["event_id"] = source_id
    return event
