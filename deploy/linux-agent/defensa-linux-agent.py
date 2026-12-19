"""Narrow Linux operator-host sensor: SSH authentication and heartbeat only.

It forwards structured metadata, never the raw journal message or commands.
This monitor has no Linux block executor.
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import re
import subprocess
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path


AUTH = re.compile(
    r"^(Failed|Accepted) (password|publickey|keyboard-interactive/pam) "
    r"for (?:invalid user )?([^ ]+) from ([0-9a-fA-F:.]+) port [0-9]+"
)
STATE = Path(os.environ.get("DEFENSA_LINUX_AGENT_STATE", "/var/lib/defensa-linux-agent/cursor"))


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def parse_auth(record: dict, target_id: str, run_id: str) -> dict | None:
    match = AUTH.match(str(record.get("MESSAGE", "")))
    cursor = record.get("__CURSOR")
    if not match or not isinstance(cursor, str) or not cursor:
        return None
    result, method, username, source_ip = match.groups()
    try:
        micros = int(record["__REALTIME_TIMESTAMP"])
        event_time = datetime.fromtimestamp(micros / 1_000_000, timezone.utc).isoformat(
            timespec="microseconds"
        ).replace("+00:00", "Z")
    except (KeyError, TypeError, ValueError, OverflowError):
        event_time = utc_now()
    digest = hashlib.sha256(f"{target_id}\0{cursor}".encode()).hexdigest()
    return {
        "schema_version": "1.0.0",
        "event_id": f"linux-ssh-{digest}",
        "event_type": "defense.endpoint.linux_event",
        "time": event_time,
        "observed_time": utc_now(),
        "run_id": run_id,
        "target_id": target_id,
        "actor": {"type": "sensor", "id": "defensa-linux-agent"},
        "severity": "info",
        "evidence_ids": [],
        "payload": {
            "sensor": "sshd",
            "collection_scope": "operator_host",
            "auth_outcome": result.lower(),
            "auth_method": method,
            "username": username[:128],
            "source_ip": source_ip,
            "journal_cursor_sha256": digest,
        },
    }


def journal(cursor: str | None) -> list[dict]:
    # OpenSSH 10 on Ubuntu 26 writes sessions as sshd-session; the ssh service
    # journal includes both that tag and older sshd messages.
    command = ["journalctl", "-u", "ssh", "-o", "json", "--no-pager"]
    command.extend(["--after-cursor", cursor] if cursor else ["-n", "1"])
    result = subprocess.run(command, check=True, capture_output=True, text=True, timeout=20)
    return [json.loads(line) for line in result.stdout.splitlines() if line.startswith("{")]


def send(url: str, token: str, event: dict) -> None:
    request = urllib.request.Request(
        url.rstrip("/") + "/v1/events",
        data=json.dumps(event, separators=(",", ":")).encode(),
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=10) as response:
        if response.status not in (200, 201):
            raise RuntimeError(f"gateway HTTP {response.status}")


def save_cursor(cursor: str) -> None:
    STATE.parent.mkdir(parents=True, exist_ok=True)
    temporary = STATE.with_suffix(".tmp")
    temporary.write_text(cursor + "\n", encoding="utf-8")
    os.replace(temporary, STATE)


def heartbeat(run_id: str, target_id: str) -> dict:
    now = utc_now()
    return {
        "schema_version": "1.0.0",
        "event_id": "linux-heartbeat-" + hashlib.sha256(f"{target_id}\0{now}".encode()).hexdigest(),
        "event_type": "defense.endpoint.heartbeat",
        "time": now,
        "observed_time": now,
        "run_id": run_id,
        "target_id": target_id,
        "actor": {"type": "sensor", "id": "defensa-linux-agent"},
        "severity": "info",
        "evidence_ids": [],
        "payload": {"sensor": "linux-agent", "collection_scope": "operator_host", "status": "alive"},
    }


def discovery(run_id: str, target_id: str) -> dict:
    """Report bounded local facts without names, addresses, accounts, or secrets."""
    now = utc_now()
    try:
        release = platform.freedesktop_os_release()
    except OSError:
        release = {}
    payload = {
        "os_family": "linux",
        "os_name": str(release.get("ID", "unknown"))[:64],
        "os_version": str(release.get("VERSION_ID", "unknown"))[:64],
        "system_role": "unknown",
        "architecture": platform.machine()[:64] or "unknown",
        "capabilities": ["ssh_auth_events"],
        "agent_version": "0.1.0",
    }
    digest = hashlib.sha256(
        json.dumps([run_id, target_id, payload], sort_keys=True).encode()
    ).hexdigest()
    return {
        "schema_version": "1.0.0",
        "event_id": "linux-discovery-" + digest,
        "event_type": "defense.endpoint.discovery",
        "time": now,
        "observed_time": now,
        "run_id": run_id,
        "target_id": target_id,
        "actor": {"type": "sensor", "id": "defensa-linux-agent"},
        "severity": "info",
        "evidence_ids": [],
        "payload": payload,
    }


def main() -> None:
    url = os.environ["DEFENSA_GATEWAY_URL"]
    token = os.environ["DEFENSA_ENDPOINT_TOKEN"]
    run_id = os.environ.get("DEFENSA_RUN_ID", "php-study-operator")
    target_id = os.environ.get("DEFENSA_TARGET_ID", "shirudo-operator01")
    interval = max(1.0, float(os.environ.get("DEFENSA_LINUX_AGENT_POLL_SECONDS", "3")))
    cursor = STATE.read_text(encoding="utf-8").strip() if STATE.exists() else None
    heartbeat_due = 0.0
    discovery_due = 0.0
    while True:
        try:
            if time.monotonic() >= discovery_due:
                send(url, token, discovery(run_id, target_id))
                discovery_due = time.monotonic() + 3600
            if time.monotonic() >= heartbeat_due:
                send(url, token, heartbeat(run_id, target_id))
                heartbeat_due = time.monotonic() + 60
            for record in journal(cursor):
                next_cursor = record.get("__CURSOR")
                if not isinstance(next_cursor, str) or not next_cursor:
                    continue
                if cursor is not None:
                    event = parse_auth(record, target_id, run_id)
                    if event:
                        send(url, token, event)
                cursor = next_cursor
                save_cursor(cursor)
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            print(f"defensa-linux-agent: {type(error).__name__}", flush=True)
        time.sleep(interval)


if __name__ == "__main__":
    main()
