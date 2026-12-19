import unittest

from defensa_azul.discovery import candidate_event, suggest_policy, validate_discovery


class DiscoveryTests(unittest.TestCase):
    def report(self, sequence=1, target="host-a"):
        return {
            "event_id": f"discovery-{sequence}",
            "event_type": "defense.endpoint.discovery",
            "run_id": "run-1",
            "target_id": target,
            "integrity": {"sequence": sequence},
            "payload": {
                "os_family": "linux",
                "os_name": "ubuntu",
                "os_version": "22.04",
                "system_role": "unknown",
                "architecture": "x86_64",
                "capabilities": ["ssh_auth_events"],
                "agent_version": "0.1.0",
            },
        }

    def test_draft_uses_latest_evidence_and_cannot_enable_actions(self):
        older = self.report()
        newer = self.report(2)
        draft = suggest_policy([newer, older], "run-1", "host-a")
        self.assertEqual("discovery-2", draft["source_event_id"])
        self.assertEqual("review_required", draft["status"])
        self.assertEqual("observe", draft["policy_draft"]["mode"])
        self.assertEqual([], draft["policy_draft"]["allowed_actions"])

    def test_rejects_policy_fields_sent_by_endpoint(self):
        report = self.report()
        report["payload"]["mode"] = "enforce"
        with self.assertRaises(ValueError):
            validate_discovery(report)

    def test_requires_stable_source_event_id(self):
        report = self.report()
        del report["event_id"]
        with self.assertRaises(ValueError):
            validate_discovery(report)

    def test_candidate_is_idempotent_and_never_enables_enforcement(self):
        report = self.report()
        first = candidate_event(report)
        second = candidate_event(report)
        self.assertEqual(first["event_id"], second["event_id"])
        self.assertEqual("defense.policy.candidate", first["event_type"])
        self.assertEqual([report["event_id"]], first["evidence_ids"])
        self.assertEqual("endpoint_self_reported", first["payload"]["source_trust"])
        self.assertEqual("3.0.0", first["payload"]["benchmark_reference"]["version"])
        self.assertEqual("observe", first["payload"]["policy_draft"]["mode"])
        self.assertEqual([], first["payload"]["policy_draft"]["allowed_actions"])

    def test_local_benchmark_checks_remain_observe_only(self):
        report = self.report()
        index = {"documents": [{"title": "CIS Ubuntu Linux 22.04 LTS Benchmark",
                                "version": "3.0.0", "source_sha256": "a" * 64,
                                "controls": [{"id": "4.1.3", "page": 471,
                                              "summary": "Review the default inbound firewall policy",
                                              "topics": ["port_enumeration"]}]}]}
        draft = candidate_event(report, index)["payload"]
        self.assertEqual("4.1.3", draft["benchmark_checks_to_review"][0]["id"])
        self.assertEqual("not_assessed", draft["benchmark_checks_to_review"][0]["assessment_status"])
        self.assertEqual("observe", draft["policy_draft"]["mode"])
        self.assertEqual([], draft["policy_draft"]["allowed_actions"])

    def test_does_not_mix_targets_or_runs(self):
        with self.assertRaises(ValueError):
            suggest_policy([self.report(target="host-b")], "run-1", "host-a")


if __name__ == "__main__":
    unittest.main()
