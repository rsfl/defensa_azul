"""Corroborate a PHP upload permission failure with a Shirudo status sample.

This is target application telemetry, not a native Shirudo denial event. A
loaded policy provides context; EACCES may have another cause.
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import UTC, datetime
from typing import Any

from .models import AuditEvent


DENIAL = re.compile(
    r"^\[(?P<stamp>[^]]+)\].*?\[php:warn\].*?\[client (?P<client>[0-9a-fA-F:.]+):\d+\] "
    r"PHP Warning:\s+move_uploaded_file\((?P<destination>/var/www/html/uploads/[^)]+)\): "
    r"Failed to open stream: Permission denied\b"
)


def _time(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("status_time needs a UTC offset")
    return parsed.astimezone(UTC)


def normalize_php_upload_denial(
    evidence: dict[str, Any], run_id: str, target_id: str
) -> dict[str, Any] | None:
    """Return a scoped observation from one Apache line and a status snapshot."""
    line = evidence.get("apache_error_line")
    if not isinstance(line, str) or (match := DENIAL.match(line)) is None:
        return None
    status = evidence.get("shirudo_status")
    if not isinstance(status, dict) or not isinstance(status.get("upatches_loaded"), list):
        raise ValueError("shirudo_status must be a status JSON document")
    stamp = datetime.strptime(match["stamp"], "%a %b %d %H:%M:%S.%f %Y").replace(tzinfo=UTC)
    sample = _time(str(evidence.get("status_time", "")))
    gap = abs((sample - stamp).total_seconds())
    loaded = status.get("status") == "ok" and any(
        isinstance(item, dict) and item.get("name") == "app-sandbox"
        for item in status["upatches_loaded"]
    )
    destination = match["destination"]
    if not re.fullmatch(r"/var/www/html/uploads/[A-Za-z0-9._-]{1,255}\.php", destination):
        return None
    absent = evidence.get("destination_exists") is False
    source_id = "src-php-denial-" + hashlib.sha256(
        json.dumps([target_id, line], separators=(",", ":")).encode()
    ).hexdigest()
    event = AuditEvent(
        event_type="defense.observation.linux_permission_denied",
        actor={"type": "sensor", "id": "defensa-php-error-adapter"},
        payload={
            "sensor": "apache_php_error_log",
            "operation": "move_uploaded_file",
            "errno": "EACCES",
            "destination": destination,
            "client_ip": match["client"],
            "destination_absent_at_sample": absent,
            "shirudo_status": status.get("status"),
            "app_sandbox_loaded_at_sample": loaded,
            "status_sample_gap_seconds": round(gap, 3),
            "policy_context_timely": gap <= 120,
            "attribution": "correlated_not_native",
            "native_shirudo_denial_event": False,
        },
        run_id=run_id,
        target_id=target_id,
        evidence_ids=[source_id],
        severity="warning",
        event_id=source_id,
        time=stamp.isoformat(timespec="microseconds").replace("+00:00", "Z"),
        observed_time=sample.isoformat(timespec="microseconds").replace("+00:00", "Z"),
    ).to_dict()
    return event
