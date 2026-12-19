import base64
import json
import os
import sys
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from defensa_azul.dashboard import DashboardHandler, build_snapshot, main
from defensa_azul.event_store import JsonlEventStore


class DashboardTests(unittest.TestCase):
    def test_autonomy_tracker_counts_verified_blocks_and_restoration_by_proposal(self):
        events = [
            {"event_type": "defense.endpoint.discovery", "event_id": "discover-1",
             "run_id": "r1", "target_id": "host-a", "payload": {
                 "os_family": "linux", "os_name": "ubuntu", "os_version": "22.04"},
             "integrity": {"sequence": 1}},
            {"event_type": "defense.decision", "target_id": "host-a",
             "payload": {"status": "allowed", "response_tier": 1}, "integrity": {"sequence": 2}},
            {"event_type": "defense.action.result", "target_id": "host-a", "incident_id": "incident-1",
             "payload": {"status": "succeeded", "action_type": "nginx_http_source_block",
                         "response_tier": 1, "proposal_id": "proposal-1", "source_ip": "172.27.0.5"},
             "integrity": {"sequence": 3}},
            {"event_type": "defense.action.result", "target_id": "host-a", "incident_id": "incident-2",
             "payload": {"status": "succeeded", "action_type": "nginx_http_source_block",
                         "response_tier": 2, "proposal_id": "proposal-2", "source_ip": "172.27.0.6",
                         "simulation": True}, "integrity": {"sequence": 4}},
            {"event_type": "defense.rollback", "target_id": "host-a",
             "payload": {"status": "completed", "proposal_id": "proposal-2"},
             "integrity": {"sequence": 5}},
            {"event_type": "defense.response.disposition", "target_id": "host-a",
             "payload": {"status": "monitor_alert"}, "integrity": {"sequence": 6}},
        ]
        summary = build_snapshot(events, {"targets": {"host-a": {"mode": "observe"}}})
        self.assertEqual((1, 1, 1), tuple(summary["counts"][key] for key in
                         ("automatic_blocks", "agent_policy_blocks", "review_monitor")))
        self.assertEqual([1, 1], [item["count"] for item in summary["block_categories"]])
        self.assertEqual("Restored", summary["recent_blocks"][0]["access"])
        self.assertEqual("No rollback recorded", summary["recent_blocks"][1]["access"])
        self.assertEqual("Lab", summary["recent_blocks"][0]["origin"])
        self.assertIn("CIS Ubuntu Linux 22.04", summary["hosts"][0]["cis_benchmark"])

    def test_host_shows_indexed_checks_without_claiming_assessment(self):
        events = [{"event_type": "defense.endpoint.discovery", "target_id": "host-a",
                   "payload": {"os_family": "linux", "os_name": "ubuntu", "os_version": "22.04"},
                   "integrity": {"sequence": 1}}]
        index = {"documents": [{"title": "CIS Ubuntu Linux 22.04 LTS Benchmark", "version": "3.0.0",
                                "source_sha256": "a" * 64,
                                "controls": [{"id": "4.1.3", "page": 471, "summary": "Review inbound policy",
                                              "topics": ["port_enumeration"]}]}]}
        host = build_snapshot(events, {"targets": {}}, index)["hosts"][0]
        self.assertIn("1 check to review", host["cis_benchmark"])
        self.assertIn("Not assessed", host["cis_benchmark"])

    def test_windows_pro_is_not_labeled_as_enterprise(self):
        events = [{"event_type": "defense.endpoint.discovery", "target_id": "windows-lab01",
                   "payload": {"os_family": "windows", "os_name": "windows_desktop",
                               "os_version": "11", "os_edition": "pro"},
                   "integrity": {"sequence": 1}}]
        host = build_snapshot(events, {"targets": {}})["hosts"][0]
        self.assertEqual("No exact CIS benchmark for Windows 11 pro", host["cis_benchmark"])

    def test_risk_breakdown_labels_simulated_recon(self):
        events = [
            {"event_type": "defense.attack.detected", "target_id": "web-1", "severity": "medium",
             "payload": {"attack_type": "port_enumeration", "simulation": True},
             "integrity": {"sequence": 1}},
            {"event_type": "defense.attack.detected", "target_id": "web-1", "severity": "medium",
             "payload": {"attack_type": "web_path_enumeration", "simulation": True},
             "integrity": {"sequence": 2}},
        ]
        summary = build_snapshot(events, {"targets": {"web-1": {"mode": "observe"}}})
        self.assertEqual([1, 1, 0], [item["count"] for item in summary["risk_categories"]])
        self.assertEqual(["Directory scan", "Port scan"],
                         [item["type"] for item in summary["recent_risks"]])
        self.assertTrue(all(item["origin"] == "Simulated" for item in summary["recent_risks"]))

    def test_short_lab_password_is_rejected_by_default(self):
        with patch.dict(os.environ, {"DEFENSA_DASHBOARD_TOKEN": "Password1"}):
            with patch.object(sys, "argv", ["dashboard"]):
                with self.assertRaises(SystemExit) as error:
                    main()
        self.assertIn("32 characters", str(error.exception))

    def test_summary_counts_events_without_exposing_payloads(self):
        events = [
            {"event_type": "defense.endpoint.discovery", "target_id": "host-a", "time": "2026-01-01T00:00:00Z",
             "payload": {"os_name": "ubuntu", "os_version": "22.04", "system_role": "server"},
             "integrity": {"sequence": 1}},
            {"event_type": "defense.policy.candidate", "target_id": "host-a", "integrity": {"sequence": 2}},
            {"event_type": "defense.attack.detected", "target_id": "host-a", "severity": "high",
             "payload": {"secret": "never-expose-this"}, "integrity": {"sequence": 3}},
            {"event_type": "defense.action.result", "target_id": "host-a",
             "payload": {"status": "succeeded", "action_type": "suspend_process", "resource": "private"},
             "integrity": {"sequence": 4}},
            {"event_type": "defense.rollback", "target_id": "host-a",
             "payload": {"status": "completed"}, "integrity": {"sequence": 5}},
        ]
        summary = build_snapshot(events, {"targets": {"host-a": {"mode": "observe"},
                                                     "host-b": {"mode": "enforce"}}})
        self.assertEqual(1, summary["counts"]["discovered_hosts"])
        self.assertEqual(2, summary["counts"]["configured_policies"])
        self.assertEqual(1, summary["counts"]["risk_signals"])
        self.assertEqual(1, summary["counts"]["actions_attempted"])
        self.assertEqual(1, summary["counts"]["rollbacks_completed"])
        self.assertNotIn("never-expose-this", json.dumps(summary))
        self.assertNotIn("private", json.dumps(summary))

    def test_http_requires_operator_password(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "policy.json").write_text('{"targets": {}}', encoding="utf-8")
            server = ThreadingHTTPServer(("127.0.0.1", 0), DashboardHandler)
            server.dashboard_token = "x" * 32
            server.event_store = JsonlEventStore(root / "events.jsonl")
            server.policy_path = root / "policy.json"
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                url = f"http://127.0.0.1:{server.server_port}/api/summary"
                with self.assertRaises(HTTPError) as blocked:
                    urlopen(url, timeout=3)
                self.assertEqual(401, blocked.exception.code)
                blocked.exception.close()
                credential = base64.b64encode(("operator:" + "x" * 32).encode()).decode()
                request = Request(url, headers={"Authorization": "Basic " + credential})
                with urlopen(request, timeout=3) as response:
                    summary = json.load(response)
                self.assertEqual(0, summary["counts"]["discovered_hosts"])
            finally:
                server.shutdown()
                thread.join()
                server.server_close()

    def test_evidence_page_and_original_download_require_authentication(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "policy.json").write_text('{"targets": {}}', encoding="utf-8")
            store = JsonlEventStore(root / "events.jsonl")
            original = store.append({
                "event_id": "test-1", "event_type": "defense.finding",
                "target_id": "<host>", "payload": {"secret": "private-evidence"},
            })
            raw = store.path.read_bytes()
            server = ThreadingHTTPServer(("127.0.0.1", 0), DashboardHandler)
            server.dashboard_token = "x" * 32
            server.event_store = store
            server.policy_path = root / "policy.json"
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                base = f"http://127.0.0.1:{server.server_port}"
                credential = base64.b64encode(("operator:" + "x" * 32).encode()).decode()
                for route in ("/evidence", "/api/evidence.jsonl?download=1"):
                    with self.assertRaises(HTTPError) as blocked:
                        urlopen(base + route, timeout=3)
                    self.assertEqual(401, blocked.exception.code)
                    blocked.exception.close()
                request = Request(base + "/evidence", headers={"Authorization": "Basic " + credential})
                with urlopen(request, timeout=3) as response:
                    page = response.read().decode("utf-8")
                    self.assertEqual("no-store", response.headers["Cache-Control"])
                self.assertIn("&lt;host&gt;", page)
                self.assertIn("Integrity: Verified", page)
                self.assertNotIn("private-evidence", page)
                request = Request(base + "/api/evidence.jsonl?download=1",
                                  headers={"Authorization": "Basic " + credential})
                with urlopen(request, timeout=3) as response:
                    self.assertEqual(raw, response.read())
                    self.assertIn("attachment", response.headers["Content-Disposition"])
                self.assertEqual(original["integrity"], json.loads(raw)["integrity"])
            finally:
                server.shutdown()
                thread.join()
                server.server_close()


if __name__ == "__main__":
    unittest.main()
