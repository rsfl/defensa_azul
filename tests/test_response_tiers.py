import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from defensa_azul.attacks import correlate_web_swarms
from defensa_azul.event_store import JsonlEventStore
from defensa_azul.response_tiers import adjudicate_web_swarm, classify_response_tier
from defensa_azul.worker import _swarm_response_events, main


class ThreeTierResponseTests(unittest.TestCase):
    def source(self, ip, label):
        observations = [
            {"event_id": f"obs-{label}-{index}", "event_type": "defense.observation.http",
             "run_id": "run-1", "target_id": "nginx-server01",
             "payload": {"source_ip": ip, "path": f"/probe-{index}"}}
            for index in range(20)
        ]
        finding = {
            "event_id": f"attack-{label}", "event_type": "defense.attack.detected",
            "run_id": "run-1", "target_id": "nginx-server01", "incident_id": f"incident-{label}",
            "time": "2026-12-19T21:00:00Z", "confidence": 0.9,
            "evidence_ids": [item["event_id"] for item in observations],
            "payload": {"attack_type": "web_path_enumeration", "source_ip": ip,
                        "distinct_values": 20, "signal_count": 20,
                        "classification_basis": "target-side-observations"},
        }
        return observations, finding

    def test_swarm_requires_second_agent_and_gate_per_source(self):
        first_obs, first = self.source("10.20.0.5", "a")
        second_obs, second = self.source("10.20.0.6", "b")
        events = [*first_obs, *second_obs, first, second]
        swarm = correlate_web_swarms(events, "run-1")
        self.assertEqual(1, len(swarm))
        self.assertEqual(2, classify_response_tier(swarm[0]))
        self.assertEqual("approved", adjudicate_web_swarm(swarm[0], events)["status"])
        config = json.loads(Path("policies/global.json").read_text(encoding="utf-8"))
        target = config["targets"]["nginx-server01"]
        target["mode"] = "enforce"
        target["nginx_http"]["allowed_sources"] = ["10.20.0.5", "10.20.0.6"]
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "policy.json"
            path.write_text(json.dumps(config), encoding="utf-8")
            response = _swarm_response_events(swarm[0], events, path)
        self.assertEqual("swarm-adjudicator", response[0]["actor"]["id"])
        self.assertEqual(2, len([event for event in response if event["event_type"] == "defense.proposal"]))
        self.assertEqual(["allowed", "allowed"],
                         [event["payload"]["status"] for event in response
                          if event["event_type"] == "defense.decision"])
        self.assertTrue(all(event["payload"]["response_tier"] == 2 for event in response))

    def test_missing_or_mismatched_observations_cannot_approve_swarm(self):
        first_obs, first = self.source("10.20.0.5", "a")
        second_obs, second = self.source("10.20.0.6", "b")
        events = [*first_obs, *second_obs, first, second]
        swarm = correlate_web_swarms(events, "run-1")[0]
        tampered = [event for event in events if event["event_id"] != "obs-b-3"]
        self.assertEqual("review_required", adjudicate_web_swarm(swarm, tampered)["status"])
        second["payload"]["source_ip"] = "10.20.0.5"
        self.assertEqual("review_required", adjudicate_web_swarm(swarm, events)["status"])

    def test_unattributed_attack_stays_monitor_only(self):
        self.assertEqual(3, classify_response_tier({
            "target_id": "nginx-server01", "confidence": 0.9,
            "payload": {"attack_type": "port_enumeration", "signal_count": 120}
        }))

    def test_rules_worker_uses_second_agent_before_swarm_policy_decisions(self):
        first_obs, _ = self.source("10.20.0.5", "a")
        second_obs, _ = self.source("10.20.0.6", "b")
        for event in [*first_obs, *second_obs]:
            event["time"] = "2026-12-19T21:00:00Z"
        config = json.loads(Path("policies/global.json").read_text(encoding="utf-8"))
        target = config["targets"]["nginx-server01"]
        target["mode"] = "enforce"
        target["nginx_http"]["allowed_sources"] = ["10.20.0.5", "10.20.0.6"]
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            store = JsonlEventStore(root / "events.jsonl")
            store.append_many([*first_obs, *second_obs])
            policy = root / "policy.json"
            policy.write_text(json.dumps(config), encoding="utf-8")
            env = {"DEFENSA_ANALYSIS_MODE": "rules", "DEFENSA_RUN_ID": "run-1",
                   "DEFENSA_EVENT_STORE": str(store.path),
                   "DEFENSA_WORKER_CHECKPOINT": str(root / "checkpoint"),
                   "DEFENSA_POLICY": str(policy), "DEFENSA_WORKER_POLL_SECONDS": "0"}
            with patch.dict(os.environ, env, clear=True), \
                 patch("defensa_azul.worker.time.sleep", side_effect=StopIteration):
                with self.assertRaises(StopIteration):
                    main()
            produced = list(store.read())
        adjudications = [item for item in produced if item["event_type"] == "defense.response.adjudication"]
        decisions = [item for item in produced if item["event_type"] == "defense.decision"]
        self.assertEqual(1, len(adjudications))
        self.assertEqual("approved", adjudications[0]["payload"]["status"])
        self.assertEqual(2, len(decisions))
        self.assertTrue(all(item["payload"]["response_tier"] == 2 for item in decisions))
        self.assertTrue(all(item["payload"]["status"] == "allowed" for item in decisions))

    def test_rules_worker_plans_single_source_tier_one_without_model(self):
        observations, _ = self.source("10.20.0.5", "solo")
        for event in observations:
            event["time"] = "2026-12-19T21:00:00Z"
        config = json.loads(Path("policies/global.json").read_text(encoding="utf-8"))
        config["targets"]["nginx-server01"]["mode"] = "enforce"
        config["targets"]["nginx-server01"]["nginx_http"]["allowed_sources"] = ["10.20.0.5"]
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            store = JsonlEventStore(root / "events.jsonl")
            store.append_many(observations)
            policy = root / "policy.json"
            policy.write_text(json.dumps(config), encoding="utf-8")
            env = {"DEFENSA_ANALYSIS_MODE": "rules", "DEFENSA_RUN_ID": "run-1",
                   "DEFENSA_EVENT_STORE": str(store.path),
                   "DEFENSA_WORKER_CHECKPOINT": str(root / "checkpoint"),
                   "DEFENSA_POLICY": str(policy), "DEFENSA_WORKER_POLL_SECONDS": "0"}
            with patch.dict(os.environ, env, clear=True), \
                 patch("defensa_azul.worker.time.sleep", side_effect=StopIteration), \
                 patch("defensa_azul.worker.analyze_attack") as model:
                with self.assertRaises(StopIteration):
                    main()
                model.assert_not_called()
            produced = list(store.read())
        decisions = [item for item in produced if item["event_type"] == "defense.decision"]
        self.assertEqual(1, len(decisions))
        self.assertEqual(1, decisions[0]["payload"]["response_tier"])
        self.assertEqual("allowed", decisions[0]["payload"]["status"])


if __name__ == "__main__":
    unittest.main()
