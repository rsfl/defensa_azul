import json
import tempfile
import unittest
from pathlib import Path

from defensa_azul.models import ActionProposal, DecisionStatus
from defensa_azul.policy import SafetyGate
from defensa_azul.response_guidance import guidance_for_attack
from defensa_azul.worker import _recommendation_events


class HttpResponsePlanningTests(unittest.TestCase):
    def attack(self, **payload_overrides):
        payload = {
            "attack_type": "web_path_enumeration", "source_ip": "172.27.0.5",
            "distinct_values": 20, "signal_count": 20,
            "classification_basis": "bounded_kali_lab_evidence_replay", "simulation": True,
        }
        payload.update(payload_overrides)
        return {"event_id": "attack-lab-1", "event_type": "defense.attack.detected",
                "run_id": "lab-1", "target_id": "nginx-server01",
                "incident_id": "incident-lab-1", "confidence": 0.9,
                "payload": payload}

    def policy(self, source="172.27.0.5", simulation=True):
        config = json.loads(Path("policies/global.json").read_text(encoding="utf-8"))
        target = config["targets"]["nginx-server01"]
        target["mode"] = "enforce"
        target["nginx_http"]["allowed_sources"] = [source]
        target["nginx_http"]["allow_simulated_evidence"] = simulation
        return config

    def test_proposal_is_bounded_and_cis_reference_is_not_assessment(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "policy.json"
            path.write_text(json.dumps(self.policy()), encoding="utf-8")
            proposal, decision = _recommendation_events(self.attack(), [], path)
        self.assertEqual("nginx_http_source_block", proposal["payload"]["action_type"])
        self.assertEqual(120, proposal["payload"]["ttl_seconds"])
        self.assertEqual("allowed", decision["payload"]["status"])
        self.assertEqual("not_assessed", proposal["payload"]["cis_guidance"]["benchmark_reference"]["assessment_status"])
        self.assertEqual("CIS Controls v8.1 13.10", guidance_for_attack(self.attack())["cis_control"]["id"])

    def test_host_benchmark_is_carried_to_proposal_without_changing_policy_decision(self):
        host_reference = {"title": "CIS Ubuntu Linux 22.04 LTS Benchmark", "version": "3.0.0",
                          "assessment_status": "not_assessed", "source_trust": "endpoint_self_reported"}
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "policy.json"
            path.write_text(json.dumps(self.policy()), encoding="utf-8")
            proposal, decision = _recommendation_events(
                self.attack(), [], path, host_benchmark=host_reference)
        self.assertEqual(host_reference, proposal["payload"]["cis_guidance"]["host_benchmark_reference"])
        self.assertEqual("allowed", decision["payload"]["status"])

    def test_default_policy_does_not_enable_block(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "policy.json"
            path.write_text(json.dumps(self.policy(source="172.27.0.99", simulation=False)), encoding="utf-8")
            _, decision = _recommendation_events(self.attack(), [], path)
        self.assertEqual("denied", decision["payload"]["status"])

    def test_local_nginx_checks_are_cited_without_changing_decision(self):
        index = {"documents": [{"title": "CIS NGINX Benchmark", "version": "3.1.0",
                                "source_sha256": "b" * 64,
                                "controls": [{"id": "5.1.1", "page": 125,
                                              "summary": "Review IP access rules for sensitive locations",
                                              "topics": ["web_path_enumeration"]}]}]}
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "policy.json"
            path.write_text(json.dumps(self.policy()), encoding="utf-8")
            proposal, decision = _recommendation_events(self.attack(), [], path, cis_index=index)
        check = proposal["payload"]["cis_guidance"]["benchmark_checks_to_review"][0]
        self.assertEqual(("5.1.1", 125, "not_assessed"),
                         (check["id"], check["page"], check["assessment_status"]))
        self.assertEqual("allowed", decision["payload"]["status"])

    def test_policy_rejects_public_and_protected_source_and_rollback_mismatch(self):
        config = self.policy()
        resource = {"src_ip": "172.27.0.5", "protocol": "tcp", "dst_port": 80,
                    "scope": "/", "rule_name": "DefensaAzul block incident-lab-1", "simulation": True}
        rollback = {"type": "remove_nginx_deny", "rule_name": resource["rule_name"],
                    "src_ip": resource["src_ip"], "automatic": True}
        proposal = ActionProposal(run_id="lab-1", target_id="nginx-server01", incident_id="incident-lab-1",
                                  action_type="nginx_http_source_block", resource=json.dumps(resource),
                                  evidence_ids=["attack-lab-1"], confidence=0.9, ttl_seconds=120,
                                  rollback=rollback, expected_effect="deny source temporarily")
        self.assertEqual(DecisionStatus.ALLOWED, SafetyGate(config).evaluate(proposal).status)
        proposal.rollback = {**rollback, "src_ip": "172.27.0.9"}
        self.assertEqual(DecisionStatus.DENIED, SafetyGate(config).evaluate(proposal).status)
        proposal.rollback = rollback
        resource["src_ip"] = "8.8.8.8"
        proposal.resource = json.dumps(resource)
        self.assertEqual(DecisionStatus.DENIED, SafetyGate(config).evaluate(proposal).status)
        config["targets"]["nginx-server01"]["nginx_http"]["allowed_sources"] = ["127.0.0.1"]
        resource["src_ip"] = "127.0.0.1"
        proposal.resource = json.dumps(resource)
        proposal.rollback = {**rollback, "src_ip": "127.0.0.1"}
        self.assertEqual(DecisionStatus.DENIED, SafetyGate(config).evaluate(proposal).status)


if __name__ == "__main__":
    unittest.main()
