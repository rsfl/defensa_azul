import unittest

from defensa_azul.discovery import suggest_policy, validate_discovery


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

    def test_does_not_mix_targets_or_runs(self):
        with self.assertRaises(ValueError):
            suggest_policy([self.report(target="host-b")], "run-1", "host-a")


if __name__ == "__main__":
    unittest.main()
