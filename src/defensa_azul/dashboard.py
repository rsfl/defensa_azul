"""Read-only operator dashboard over the local audit store."""

from __future__ import annotations

import argparse
import base64
import fcntl
import hmac
import html
import json
import re
from collections import Counter
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import parse_qs, urlparse

from .event_store import JsonlEventStore
from .benchmarks import match_benchmark
from .cis_local import checks_for, index_path, load_index
from .response_guidance import NGINX_BENCHMARK


RISK_TYPES = {"defense.attack.detected", "defense.finding", "defense.health.degraded"}
BLOCK_ACTIONS = {"nginx_http_source_block", "windows_firewall_block", "linux_nftables_block"}
REVIEW_STATUSES = {"denied", "recommendation_only", "review_required", "monitor_alert"}
INCIDENT_ID = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")
RISK_LABELS = {
    "port_enumeration": ("port_scan", "Port scan"),
    "web_path_enumeration": ("directory_scan", "Directory scan"),
}


def build_evidence_page(events: list[dict[str, Any]], *, filename: str,
                        integrity_issues: int, incident_id: str | None = None) -> bytes:
    """Render an escaped index; the original audit records are a separate download."""
    if incident_id:
        events = [event for event in events if event.get("incident_id") == incident_id]
    rows = []
    for event in events[-100:][::-1]:
        values = (
            event.get("integrity", {}).get("sequence", ""),
            event.get("time", ""),
            event.get("event_type", ""),
            event.get("target_id", ""),
            event.get("severity", ""),
            event.get("event_id", ""),
        )
        rows.append("<tr>" + "".join(f"<td>{html.escape(str(value))}</td>" for value in values) + "</tr>")
    status = "Verified" if integrity_issues == 0 else f"{integrity_issues} integrity issue(s)"
    page = f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>Defensa Azul · Evidence log</title>
<style>body{{font:14px Segoe UI,system-ui,sans-serif;background:#07111c;color:#e8f2fa;margin:0}}
main{{max-width:1400px;margin:auto;padding:32px}}a{{color:#75ddef}}header{{display:flex;justify-content:space-between;gap:20px;align-items:center}}
h1{{font-size:30px;margin:22px 0 8px}}p{{color:#a7c0cc;line-height:1.5}}.badge{{display:inline-block;padding:6px 11px;border:1px solid #347581;border-radius:99px;color:#a5e8df}}
.panel{{background:#0d2032;border:1px solid #284b60;border-radius:15px;overflow:auto;margin-top:22px}}
table{{border-collapse:collapse;width:100%;min-width:850px}}th,td{{text-align:left;padding:12px 15px;border-bottom:1px solid #244255;white-space:nowrap}}
th{{font-size:11px;color:#86aabb;text-transform:uppercase;letter-spacing:.1em}}tr:last-child td{{border:0}}</style></head>
<body><main><header><strong>DEFENSA AZUL</strong><a href="/">← Dashboard</a></header>
<h1>Evidence log</h1><p>Source file: <code>{html.escape(filename)}</code> · {len(events)} audit events{(' · Incident: ' + html.escape(incident_id)) if incident_id else ''} · <span class="badge">Integrity: {status}</span></p>
<p>The table shows the latest 100 event headers. <a href="/api/evidence.jsonl?download=1">Download the complete original JSONL audit log</a>. This file may contain sensitive evidence; handle it as an audit record.</p>
<div class="panel"><table><thead><tr><th>Sequence</th><th>Time</th><th>Event type</th><th>Target</th><th>Severity</th><th>Event ID</th></tr></thead>
<tbody>{''.join(rows) if rows else '<tr><td colspan="6">No evidence recorded yet</td></tr>'}</tbody></table></div></main></body></html>"""
    return page.encode("utf-8")


def build_snapshot(events: Iterable[dict[str, Any]], policy: dict[str, Any],
                   cis_index: dict[str, Any] | None = None) -> dict[str, Any]:
    """Return aggregate counts and short timelines without raw evidence or resources."""
    targets = policy.get("targets", {})
    if not isinstance(targets, dict):
        targets = {}
    ordered = sorted(events, key=lambda item: int(item.get("integrity", {}).get("sequence", 0)))
    discoveries: dict[str, dict[str, Any]] = {}
    candidate_ids: set[str] = set()
    risk_events: list[dict[str, Any]] = []
    action_events: list[dict[str, Any]] = []
    block_events: list[dict[str, Any]] = []
    review_events: list[dict[str, Any]] = []
    completed_rollbacks: set[str] = set()
    rollback_count = 0
    for event in ordered:
        kind = event.get("event_type")
        target_id = event.get("target_id")
        if kind == "defense.endpoint.discovery" and isinstance(target_id, str):
            discoveries[target_id] = event
        elif kind == "defense.policy.candidate" and isinstance(target_id, str):
            candidate_ids.add(target_id)
        elif kind in RISK_TYPES:
            risk_events.append(event)
        elif kind == "defense.action.result":
            action_events.append(event)
            payload = event.get("payload", {})
            if (payload.get("action_type") in BLOCK_ACTIONS
                    and payload.get("status") in {"succeeded", "executed"}
                    and str(payload.get("response_tier")) in {"1", "2"}):
                block_events.append(event)
        elif kind == "defense.rollback" and event.get("payload", {}).get("status") == "completed":
            rollback_count += 1
            proposal_id = event.get("payload", {}).get("proposal_id")
            if isinstance(proposal_id, str):
                completed_rollbacks.add(proposal_id)
        if kind in {"defense.decision", "defense.response.adjudication", "defense.response.disposition"}:
            if event.get("payload", {}).get("status") in REVIEW_STATUSES:
                review_events.append(event)

    risk_counts = Counter(str(item.get("target_id") or "unknown") for item in risk_events)
    risk_categories: Counter[str] = Counter()
    for item in risk_events:
        attack_type = str(item.get("payload", {}).get("attack_type") or "")
        category, _ = RISK_LABELS.get(attack_type, ("other", "Other signal"))
        risk_categories[category] += 1
    action_counts = Counter(str(item.get("target_id") or "unknown") for item in action_events)
    hosts = []
    for target_id in sorted(set(discoveries) | set(targets)):
        report = discoveries.get(target_id, {})
        facts = report.get("payload", {})
        target_policy = targets.get(target_id, {})
        benchmark = match_benchmark(facts) if report else None
        benchmark_source = "Discovered OS"
        if benchmark is None and isinstance(target_policy, dict) and "nginx_http" in target_policy:
            benchmark = NGINX_BENCHMARK
            benchmark_source = "Configured service"
        indexed_checks = checks_for(cis_index or {}, benchmark)
        if benchmark:
            benchmark_label = (f"{benchmark['title']} v{benchmark['version']} · Not assessed · "
                               f"{benchmark_source}")
            if indexed_checks:
                count = len(indexed_checks)
                benchmark_label += f" · {count} {'check' if count == 1 else 'checks'} to review"
        elif facts.get("os_name") == "windows_desktop" and facts.get("os_version") == "11":
            edition = str(facts.get("os_edition") or "unknown")
            benchmark_label = (f"No exact CIS benchmark for Windows 11 {edition}"
                               if edition != "unknown" else "Windows edition needed for exact CIS match")
        else:
            benchmark_label = "No exact match"
        hosts.append({
            "target_id": target_id,
            "discovered": bool(report),
            "inventory_state": "Discovered" if report else "Policy only",
            "os": " ".join(str(facts.get(key) or "") for key in ("os_name", "os_version", "os_edition")
                           if facts.get(key) and facts.get(key) != "unknown").strip() or "unknown",
            "role": str(facts.get("system_role") or "unknown"),
            "policy_mode": str(target_policy.get("mode", "undeclared")) if isinstance(target_policy, dict) else "invalid",
            "last_discovery": report.get("time"),
            "risk_signals": risk_counts[target_id],
            "actions": action_counts[target_id],
            "candidate_pending_review": target_id in candidate_ids,
            "cis_benchmark": benchmark_label,
        })

    block_counts = Counter(str(item.get("payload", {}).get("response_tier")) for item in block_events)
    blocks = []
    for event in block_events[-20:][::-1]:
        payload = event["payload"]
        proposal_id = payload.get("proposal_id")
        tier = str(payload.get("response_tier"))
        blocks.append({
            "time": str(event.get("time") or ""),
            "target_id": str(event.get("target_id") or "unknown"),
            "source_ip": str(payload.get("source_ip") or "Not reported"),
            "decision": "Automatic policy" if tier == "1" else "Agent + policy",
            "result": "Blocked (verified)",
            "access": "Restored" if proposal_id in completed_rollbacks else "No rollback recorded",
            "incident_id": str(event.get("incident_id") or ""),
            "origin": "Lab" if payload.get("simulation") is True else "Observed",
        })

    def short_event(event: dict[str, Any], *, action: bool = False) -> dict[str, str]:
        payload = event.get("payload", {})
        attack_type = str(payload.get("attack_type") or "")
        return {
            "time": str(event.get("time") or ""),
            "target_id": str(event.get("target_id") or "unknown"),
            "type": str(payload.get("action_type") or "unknown") if action else RISK_LABELS.get(attack_type, ("", str(event.get("event_type") or "unknown")))[1],
            "severity_or_status": str(payload.get("status") if action else event.get("severity") or "info"),
            "origin": "Simulated" if payload.get("simulation") is True else "Observed",
        }

    modes = Counter(
        str(item.get("mode", "unknown")) if isinstance(item, dict) else "invalid"
        for item in targets.values()
    )
    return {
        "counts": {
            "discovered_hosts": len(discoveries),
            "configured_policies": len(targets),
            "policy_candidates": len(candidate_ids),
            "risk_signals": len(risk_events),
            "actions_attempted": len(action_events),
            "actions_succeeded": sum(item.get("payload", {}).get("status") in {"succeeded", "executed"} for item in action_events),
            "rollbacks_completed": rollback_count,
            "automatic_blocks": block_counts["1"],
            "agent_policy_blocks": block_counts["2"],
            "review_monitor": len(review_events),
        },
        "policy_modes": dict(modes),
        "risk_categories": [
            {"id": category, "label": label, "count": risk_categories[category]}
            for category, label in (("port_scan", "Port scans"), ("directory_scan", "Directory scans"), ("other", "Other signals"))
        ],
        "block_categories": [
            {"id": "automatic", "label": "Automatic policy", "count": block_counts["1"]},
            {"id": "agent_policy", "label": "Agent + policy", "count": block_counts["2"]},
        ],
        "recent_blocks": blocks,
        "hosts": hosts,
        "recent_risks": [short_event(item) for item in risk_events[-15:][::-1]],
        "recent_actions": [short_event(item, action=True) for item in action_events[-15:][::-1]],
        "last_sequence": int(ordered[-1].get("integrity", {}).get("sequence", 0)) if ordered else 0,
    }


class DashboardHandler(BaseHTTPRequestHandler):
    def _authorized(self) -> bool:
        supplied = self.headers.get("Authorization", "")
        expected = "Basic " + base64.b64encode(f"operator:{self.server.dashboard_token}".encode()).decode()  # type: ignore[attr-defined]
        if hmac.compare_digest(supplied, expected):
            return True
        self.send_response(HTTPStatus.UNAUTHORIZED)
        self.send_header("WWW-Authenticate", 'Basic realm="Defensa Azul Dashboard"')
        self.send_header("Content-Length", "0")
        self.end_headers()
        return False

    def _send(self, body: bytes, content_type: str, *, download: bool = False) -> None:
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
        self.send_header("X-Content-Type-Options", "nosniff")
        if download:
            self.send_header("Content-Disposition", 'attachment; filename="defensa-evidence.jsonl"')
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        if not self._authorized():
            return
        parsed = urlparse(self.path)
        path = parsed.path
        if path == "/":
            self._send(Path(__file__).with_name("dashboard.html").read_bytes(), "text/html; charset=utf-8")
        elif path == "/dashboard.js":
            self._send(Path(__file__).with_name("dashboard.js").read_bytes(), "text/javascript; charset=utf-8")
        elif path == "/api/summary":
            policy = json.loads(self.server.policy_path.read_text(encoding="utf-8"))  # type: ignore[attr-defined]
            store = self.server.event_store  # type: ignore[attr-defined]
            snapshot = build_snapshot(store.read(), policy, load_index(index_path(store.path)))
            self._send(json.dumps(snapshot, sort_keys=True).encode(), "application/json")
        elif path == "/evidence":
            store = self.server.event_store  # type: ignore[attr-defined]
            events = list(store.read())
            incident_id = parse_qs(parsed.query).get("incident_id", [None])[0]
            if incident_id is not None and not INCIDENT_ID.fullmatch(incident_id):
                self.send_error(HTTPStatus.BAD_REQUEST)
                return
            self._send(build_evidence_page(events, filename=store.path.name,
                                           integrity_issues=len(store.verify()),
                                           incident_id=incident_id), "text/html; charset=utf-8")
        elif path == "/api/evidence.jsonl":
            store = self.server.event_store  # type: ignore[attr-defined]
            if store.path.exists():
                with store.path.open("rb") as handle:
                    fcntl.flock(handle.fileno(), fcntl.LOCK_SH)
                    try:
                        body = handle.read()
                    finally:
                        fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
            else:
                body = b""
            self._send(body, "application/x-ndjson; charset=utf-8",
                       download=parse_qs(parsed.query).get("download") == ["1"])
        else:
            self.send_error(HTTPStatus.NOT_FOUND)

    def log_message(self, format: str, *args: Any) -> None:
        # Keep the console free of request paths and credentials.
        return


def main() -> None:
    parser = argparse.ArgumentParser(description="Local read-only Defensa Azul dashboard")
    parser.add_argument("--event-store", default="data/events.jsonl")
    parser.add_argument("--policy", default="policies/global.json")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=18081)
    parser.add_argument("--local-lab", action="store_true", help="allow a short password for a disposable, loopback-published lab")
    args = parser.parse_args()
    import os
    token = os.environ.get("DEFENSA_DASHBOARD_TOKEN", "")
    minimum_length = 8 if args.local_lab else 32
    if len(token) < minimum_length:
        raise SystemExit(f"DEFENSA_DASHBOARD_TOKEN must be at least {minimum_length} characters")
    server = ThreadingHTTPServer((args.host, args.port), DashboardHandler)
    server.dashboard_token = token  # type: ignore[attr-defined]
    server.event_store = JsonlEventStore(args.event_store)  # type: ignore[attr-defined]
    server.policy_path = Path(args.policy)  # type: ignore[attr-defined]
    print(f"Dashboard listening on http://{args.host}:{args.port}/", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
