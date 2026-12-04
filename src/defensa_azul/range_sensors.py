"""Scoped Attack Range observations from Zeek, Nginx, and Linux auth logs."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

from .models import AuditEvent, utc_now


NGINX = re.compile(
    r'^(?P<client>\S+) \S+ \S+ \[(?P<stamp>[^]]+)\] '
    r'"(?P<method>[A-Z]+) (?P<path>\S+) HTTP/[^\"]+" (?P<status>\d{3}) '
)
LINUX_SSH = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2}) "
    r"(?P<hms>\d{2}:\d{2}:\d{2}) (?P<host>[A-Za-z0-9.-]+) "
    r"sshd(?:-session)?\[\d+\]: (?P<outcome>Accepted|Failed) password for "
    r"(?:(?:invalid user) )?(?P<user>\S+) from (?P<source>\S+) "
    r"port (?P<port>\d+) ssh2(?:\s|$)"
)


def _utc(value: str) -> str:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("source timestamp needs an offset")
    return parsed.astimezone(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _source_id(run_id: str, target_id: str, record: dict[str, Any]) -> str:
    canonical = json.dumps([run_id, target_id, record], sort_keys=True, separators=(",", ":"))
    return "src-range-" + hashlib.sha256(canonical.encode()).hexdigest()


def _line_identity(record: dict[str, Any]) -> bool:
    return (
        isinstance(record.get("source_key"), str)
        and 0 < len(record["source_key"]) <= 256
        and isinstance(record.get("offset"), int)
        and record["offset"] >= 0
        and isinstance(record.get("line"), str)
        and 0 < len(record["line"]) <= 4096
    )


def normalize_range_zeek_conn(
    record: dict[str, Any], run_id: str, *, target_ip: str, target_id: str
) -> dict[str, Any] | None:
    """Keep one connection UID to one declared destination; never infer access."""
    if record.get("id.resp_h") != target_ip or not record.get("uid"):
        return None
    try:
        observed = _utc(str(record["ts"]))
        source = str(ipaddress.ip_address(str(record["id.orig_h"])))
        port = int(record["id.resp_p"])
        if not 1 <= port <= 65535:
            return None
    except (KeyError, ValueError, TypeError):
        return None
    source_id = _source_id(run_id, target_id, {
        "sensor": "zeek-conn", "target_ip": target_ip, "uid": record["uid"]
    })
    return AuditEvent(
        event_type="defense.observation.network",
        actor={"type": "sensor", "id": "range-zeek-conn"},
        payload={
            "source_ip": source,
            "destination_ip": target_ip,
            "destination_port": port,
            "protocol": record.get("proto"),
            "connection_state": record.get("conn_state"),
            "zeek_uid": record["uid"],
            "source_identity_basis": "zeek_observed_peer",
        },
        run_id=run_id,
        target_id=target_id,
        evidence_ids=[source_id],
        event_id=source_id,
        time=utc_now(),
        observed_time=observed,
    ).to_dict()


def normalize_range_nginx(
    record: dict[str, Any], run_id: str, *, target_id: str
) -> dict[str, Any] | None:
    """Parse the range's combined access log without retaining query strings."""
    if target_id != "nginx-server01" or not _line_identity(record):
        return None
    match = NGINX.match(record["line"])
    if match is None:
        return None
    try:
        source = str(ipaddress.ip_address(match["client"]))
        observed = datetime.strptime(match["stamp"], "%d/%b/%Y:%H:%M:%S %z")
        status = int(match["status"])
    except ValueError:
        return None
    source_id = _source_id(run_id, target_id, {
        "sensor": "nginx-access", "source_key": record["source_key"],
        "offset": record["offset"], "line": record["line"]
    })
    return AuditEvent(
        event_type="defense.observation.http",
        actor={"type": "sensor", "id": "range-nginx-access"},
        payload={
            "source_ip": source,
            "source_identity_basis": "nginx_logged_peer",
            "method": match["method"],
            "path": urlsplit(match["path"][:2048]).path,
            "status": status,
        },
        run_id=run_id,
        target_id=target_id,
        evidence_ids=[source_id],
        event_id=source_id,
        time=utc_now(),
        observed_time=observed.astimezone(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z"),
    ).to_dict()


def normalize_range_linux_auth(
    record: dict[str, Any], run_id: str, *, target_id: str
) -> dict[str, Any] | None:
    """Parse only target SSH outcomes; the journal has no remote sudo command."""
    if target_id != "linux-server01" or not _line_identity(record):
        return None
    match = LINUX_SSH.match(record["line"])
    if match is None or match["host"] != "linux-server01":
        return None
    try:
        source = str(ipaddress.ip_address(match["source"]))
        year = int(record["year"])
        if not 2020 <= year <= 2100:
            return None
        observed = datetime.strptime(
            f"{year} {match['month']} {match['day']} {match['hms']}",
            "%Y %b %d %H:%M:%S",
        ).replace(tzinfo=UTC)
    except (KeyError, ValueError, TypeError):
        return None
    source_id = _source_id(run_id, target_id, {
        "sensor": "linux-auth", "source_key": record["source_key"],
        "offset": record["offset"], "line": record["line"]
    })
    return AuditEvent(
        event_type="defense.observation.authentication",
        actor={"type": "sensor", "id": "range-linux-auth"},
        payload={
            "source_ip": source,
            "source_identity_basis": "sshd_logged_peer",
            "user": match["user"],
            "outcome": "accepted" if match["outcome"] == "Accepted" else "failed",
            "service": "ssh",
            "remote_port": int(match["port"]),
            "command_visibility": "none",
        },
        run_id=run_id,
        target_id=target_id,
        evidence_ids=[source_id],
        event_id=source_id,
        time=utc_now(),
        observed_time=observed.isoformat(timespec="seconds").replace("+00:00", "Z"),
    ).to_dict()
