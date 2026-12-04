import unittest

from defensa_azul.attacks import correlate_shirudo_php_denials


class ShirudoPhpFindingTest(unittest.TestCase):
    def observation(self):
        return {
            "event_id": "src-php-denial-test-1",
            "event_type": "defense.observation.linux_permission_denied",
            "time": "2026-11-26T14:42:40Z",
            "run_id": "shirudo-casedrop-v2-live-test",
            "target_id": "shirudo-casedrop01",
            "payload": {
                "operation": "move_uploaded_file",
                "errno": "EACCES",
                "destination": "/var/www/html/uploads/proof.php",
                "app_sandbox_loaded_at_sample": True,
                "policy_context_timely": True,
                "destination_absent_at_sample": True,
                "attribution": "correlated_not_native",
                "native_shirudo_denial_event": False,
                "status_sample_gap_seconds": 2.1,
            },
        }

    def test_correlated_denial_creates_stable_monitoring_finding(self):
        source = self.observation()
        first = correlate_shirudo_php_denials([source], source["run_id"])
        second = correlate_shirudo_php_denials([source], source["run_id"])
        self.assertEqual(len(first), 1)
        self.assertEqual(first[0]["event_id"], second[0]["event_id"])
        self.assertEqual(first[0]["evidence_ids"], [source["event_id"]])
        self.assertEqual(first[0]["payload"]["attribution"], "correlated_not_native")
        self.assertFalse(first[0]["payload"]["native_shirudo_denial_event"])
        self.assertEqual(first[0]["payload"]["source_identity"], "unverified_local_relay")

    def test_missing_causal_context_does_not_create_finding(self):
        for field, value in (
            ("app_sandbox_loaded_at_sample", False),
            ("policy_context_timely", False),
            ("destination_absent_at_sample", False),
            ("attribution", "native"),
            ("native_shirudo_denial_event", True),
        ):
            with self.subTest(field=field):
                source = self.observation()
                source["payload"][field] = value
                self.assertEqual(correlate_shirudo_php_denials([source], source["run_id"]), [])

    def test_wrong_run_or_target_is_ignored(self):
        source = self.observation()
        self.assertEqual(correlate_shirudo_php_denials([source], "other"), [])
        source["target_id"] = "unrelated"
        self.assertEqual(correlate_shirudo_php_denials([source], source["run_id"]), [])


if __name__ == "__main__":
    unittest.main()
