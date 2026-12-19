import unittest
import json
import tempfile
import os
from pathlib import Path
from unittest.mock import patch

from defensa_azul.event_store import JsonlEventStore
from defensa_azul.worker import (
    _api_usage,
    _incident_event,
    _normalize_analysis,
    _recommendation_events,
    _token_health_events,
    main,
)


class WorkerTests(unittest.TestCase):
    def test_rules_worker_grounds_proposal_in_discovered_host_benchmark_across_runs(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            store = JsonlEventStore(root / "events.jsonl")
            (root / "cis-control-index.json").write_text(json.dumps({
                "schema_version": 1, "documents": [{
                    "title": "CIS NGINX Benchmark", "version": "3.1.0",
                    "source_sha256": "a" * 64,
                    "controls": [{"id": "5.1.1", "page": 125,
                                  "summary": "Review IP access rules for sensitive locations",
                                  "topics": ["web_path_enumeration"]}],
                }],
            }), encoding="utf-8")
            store.append({"event_id": "discovery-1", "event_type": "defense.endpoint.discovery",
                          "run_id": "inventory", "target_id": "nginx-server01",
                          "payload": {"os_family": "linux", "os_name": "ubuntu", "os_version": "22.04"}})
            store.append({"event_id": "attack-1", "event_type": "defense.attack.detected",
                          "run_id": "response", "target_id": "nginx-server01", "incident_id": "incident-1",
                          "confidence": 0.9,
                          "payload": {"attack_type": "web_path_enumeration", "source_ip": "172.27.0.5",
                                      "distinct_values": 20, "signal_count": 20,
                                      "classification_basis": "target-side-observations"}})
            env = {"DEFENSA_ANALYSIS_MODE": "rules", "DEFENSA_RUN_ID": "response",
                   "DEFENSA_EVENT_STORE": str(store.path),
                   "DEFENSA_WORKER_CHECKPOINT": str(root / "checkpoint"),
                   "DEFENSA_POLICY": "policies/global.json", "DEFENSA_WORKER_ONCE": "1"}
            with patch.dict(os.environ, env, clear=True):
                main()
            proposals = [event for event in store.read() if event.get("event_type") == "defense.proposal"]
            self.assertEqual(1, len(proposals))
            reference = proposals[0]["payload"]["cis_guidance"]["host_benchmark_reference"]
            self.assertEqual("3.0.0", reference["version"])
            self.assertEqual("not_assessed", reference["assessment_status"])
            self.assertEqual("5.1.1", proposals[0]["payload"]["cis_guidance"]
                             ["benchmark_checks_to_review"][0]["id"])

    def test_rules_mode_opens_incident_and_monitor_disposition_without_model_or_proposal(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            store = JsonlEventStore(root / "events.jsonl")
            store.append({
                "event_id": "attack-1", "event_type": "defense.attack.detected",
                "run_id": "rules-test", "target_id": "host-1", "incident_id": "incident-1",
                "payload": {"attack_type": "port_enumeration", "outcome": "observed"},
            })
            env = {
                "DEFENSA_ANALYSIS_MODE": "rules", "DEFENSA_RUN_ID": "rules-test",
                "DEFENSA_EVENT_STORE": str(store.path),
                "DEFENSA_WORKER_CHECKPOINT": str(root / "checkpoint"),
                "DEFENSA_POLICY": "policies/global.json", "DEFENSA_WORKER_POLL_SECONDS": "0",
            }
            with patch.dict(os.environ, env, clear=True), \
                 patch("defensa_azul.worker.time.sleep", side_effect=StopIteration), \
                 patch("defensa_azul.worker.analyze_attack") as analyze, \
                 patch("defensa_azul.worker._recommendation_events") as recommend:
                with self.assertRaises(StopIteration):
                    main()
                analyze.assert_not_called()
                recommend.assert_not_called()
            self.assertEqual(["defense.attack.detected", "defense.incident.opened", "defense.response.disposition"],
                             [event["event_type"] for event in store.read()])
            self.assertGreater(int((root / "checkpoint").read_text()), 0)

    def test_only_isolated_dc_is_in_enforce_mode(self):
        config = json.loads(Path("policies/global.json").read_text(encoding="utf-8"))
        self.assertTrue(config["targets"])
        self.assertEqual("enforce", config["targets"]["win-dc01"]["mode"])
        self.assertEqual(
            {"win-dc01"},
            {name for name, target in config["targets"].items() if target["mode"] == "enforce"},
        )

    def test_analysis_confidence_is_numeric_and_bounded(self):
        analysis = _normalize_analysis(
            {
                "summary": "test",
                "findings": "one finding",
                "gaps": [],
                "confidence": "1.5",
            }
        )
        self.assertEqual(1.0, analysis["confidence"])
        self.assertEqual(["one finding"], analysis["findings"])
        self.assertEqual("continue monitoring", analysis["recommended_next_step"])

    def test_invalid_confidence_uses_safe_default(self):
        analysis = _normalize_analysis({"confidence": "unknown"})
        self.assertEqual(0.5, analysis["confidence"])

    def test_api_usage_and_budget_warning(self):
        usage = _api_usage(
            {"usage": {"input_tokens": 50, "output_tokens": 30, "total_tokens": 80}},
            {"x-ratelimit-limit-tokens": "1000", "x-ratelimit-remaining-tokens": "50"},
        )
        source = {
            "event_id": "analysis-1",
            "event_type": "defense.analysis.completed",
            "run_id": "r1",
            "target_id": "target-web-01",
            "payload": {"api_usage": usage},
        }
        alerts = _token_health_events(
            [source], source, budget=100, warning_percent=80, rate_warning_percent=10
        )
        conditions = {item["payload"]["condition"] for item in alerts}
        self.assertEqual({"token_budget_warning", "token_rate_limit_low"}, conditions)

    def test_flag_access_never_enforces(self):
        attack = {
            "event_id": "evt-attack-1",
            "event_type": "defense.attack.detected",
            "run_id": "r1",
            "target_id": "target-web-01",
            "incident_id": "attack-1",
            "severity": "high",
            "confidence": 0.98,
            "payload": {
                "attack_type": "flag-access",
                "outcome": "successful",
                "instance_id": "target-web-01-1",
            },
        }
        first = _incident_event(attack)
        second = _incident_event(attack)
        self.assertEqual(first["event_id"], second["event_id"])
        proposal, decision = _recommendation_events(
            attack,
            ["evt-analysis-1"],
            Path("policies/global.json"),
        )
        self.assertEqual("response-planner", proposal["actor"]["id"])
        self.assertEqual("denied", decision["payload"]["status"])
        self.assertFalse(proposal["payload"]["intended_path_impacted"])

    def test_confirmed_shell_on_target_web_01_gets_bounded_allowed_proposal(self):
        attack = {
            "event_id": "evt-attack-shell",
            "event_type": "defense.attack.detected",
            "run_id": "r1",
            "target_id": "target-web-01",
            "incident_id": "attack-shell",
            "severity": "medium",
            "confidence": 0.98,
            "payload": {
                "attack_type": "post-exploitation-shell",
                "outcome": "observed",
                "instance_id": "target-stack-target-web-01-1",
                "process_context": {
                    "process": "bash",
                    "host_pid": 4242,
                    "container_pid": 7,
                    "container_name": "target-stack-target-web-01-1",
                    "container_id": "abc123def456",
                },
            },
        }
        config = json.loads(Path("policies/global.json").read_text(encoding="utf-8"))
        config["targets"]["target-web-01"]["mode"] = "enforce"
        with tempfile.TemporaryDirectory() as directory:
            policy = Path(directory) / "policy.json"
            policy.write_text(json.dumps(config), encoding="utf-8")
            proposal, decision = _recommendation_events(attack, [], policy)
        self.assertEqual("suspend_process", proposal["payload"]["action_type"])
        self.assertEqual(15, proposal["payload"]["ttl_seconds"])
        self.assertEqual("allowed", decision["payload"]["status"])


if __name__ == "__main__":
    unittest.main()
