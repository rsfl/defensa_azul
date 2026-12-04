from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request
import ssl
from pathlib import Path

from .event_store import JsonlEventStore
from .integrations import to_splunk_hec


def collector_url(base_url: str) -> str:
    value = base_url.rstrip("/")
    if value.endswith("/services/collector/event"):
        return value
    return f"{value}/services/collector/event"


def _verify_tls() -> bool:
    return os.environ.get("SPLUNK_HEC_VERIFY_TLS", "true").lower() not in {"0", "false", "no"}


def send_hec(event: dict, *, url: str, token: str, host: str, index: str | None) -> None:
    send_hec_batch([event], url=url, token=token, host=host, index=index)


def send_hec_batch(events: list[dict], *, url: str, token: str, host: str,
                   index: str | None) -> None:
    if not events:
        return
    body = b"".join(json.dumps(to_splunk_hec(event, host=host, index=index),
                               separators=(",", ":")).encode("utf-8") for event in events)
    request = urllib.request.Request(
        collector_url(url),
        data=body,
        headers={
            "Authorization": f"Splunk {token}",
            "Content-Type": "application/json",
            "User-Agent": "DefensaAzul/0.1",
        },
        method="POST",
    )
    context = None if _verify_tls() else ssl._create_unverified_context()
    with urllib.request.urlopen(request, timeout=15, context=context) as response:
        result = json.load(response)
        if response.status not in {200, 201} or result.get("code") != 0:
            raise RuntimeError(f"Splunk HEC returned status {response.status}")


def main() -> None:
    url = os.environ.get("SPLUNK_HEC_URL", "")
    token = os.environ.get("SPLUNK_HEC_TOKEN", "")
    if not url or not token:
        raise SystemExit("SPLUNK_HEC_URL and SPLUNK_HEC_TOKEN are required")
    host = os.environ.get("SPLUNK_HEC_HOST", "defense-agent-host")
    index = os.environ.get("SPLUNK_HEC_INDEX") or None
    store = JsonlEventStore(os.environ.get("DEFENSA_EVENT_STORE", "/data/events.jsonl"))
    checkpoint_path = Path(os.environ.get("DEFENSA_SPLUNK_CHECKPOINT", "/data/splunk.checkpoint"))
    interval = float(os.environ.get("DEFENSA_SPLUNK_POLL_SECONDS", "2"))

    while True:
        checkpoint = int(checkpoint_path.read_text().strip() or "0") if checkpoint_path.exists() else 0
        pending: list[dict] = []
        pending_bytes = 0
        pending_last = checkpoint
        failed = False

        def flush() -> bool:
            nonlocal pending_bytes, pending_last
            if not pending:
                return True
            try:
                send_hec_batch(pending, url=url, token=token, host=host, index=index)
            except (urllib.error.URLError, TimeoutError, RuntimeError) as exc:
                print(f"Splunk export failed at sequence {pending_last}: {type(exc).__name__}", flush=True)
                return False
            checkpoint_path.write_text(f"{pending_last}\n", encoding="utf-8")
            pending.clear()
            pending_bytes = 0
            return True

        for event in store.read_since(checkpoint):
            sequence = int(event.get("integrity", {}).get("sequence", 0))
            if sequence <= checkpoint:
                continue
            event_bytes = len(json.dumps(event, separators=(",", ":")))
            if pending and (len(pending) >= 200 or pending_bytes + event_bytes > 750_000):
                if not flush():
                    failed = True
                    break
            pending.append(event)
            pending_bytes += event_bytes
            pending_last = sequence
        if not failed:
            failed = not flush()
        if failed:
            time.sleep(min(interval * 2, 30))
        else:
            time.sleep(interval)


if __name__ == "__main__":
    main()
