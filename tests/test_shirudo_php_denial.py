import unittest

from defensa_azul.shirudo_php_denial import normalize_php_upload_denial


LINE = (
    "[Wed Nov 25 11:32:29.044129 2026] [php:warn] [pid 32865:tid 32865] "
    "[client 127.0.0.1:46498] PHP Warning:  "
    "move_uploaded_file(/var/www/html/uploads/ab1a15fc2de7-proof.php): "
    "Failed to open stream: Permission denied in /var/www/html/submit.php on line 29"
)


class ShirudoPhpDenialTests(unittest.TestCase):
    def evidence(self, *, loaded=True, status_time="2026-11-25T11:32:40Z"):
        return {
            "apache_error_line": LINE,
            "shirudo_status": {"status": "ok", "upatches_loaded":
                               ([{"name": "app-sandbox"}] if loaded else [])},
            "status_time": status_time,
            "destination_exists": False,
        }

    def test_real_shape_is_scoped_stable_and_does_not_claim_native_denial(self):
        event = normalize_php_upload_denial(self.evidence(), "run-1", "shirudo-casedrop01")
        self.assertEqual(event["event_type"], "defense.observation.linux_permission_denied")
        self.assertEqual(event["target_id"], "shirudo-casedrop01")
        self.assertEqual(event["payload"]["errno"], "EACCES")
        self.assertTrue(event["payload"]["app_sandbox_loaded_at_sample"])
        self.assertTrue(event["payload"]["destination_absent_at_sample"])
        self.assertTrue(event["payload"]["policy_context_timely"])
        self.assertFalse(event["payload"]["native_shirudo_denial_event"])
        self.assertEqual(event["event_id"],
                         normalize_php_upload_denial(self.evidence(), "run-1", "shirudo-casedrop01")["event_id"])
        self.assertNotIn("PHP Warning", str(event))

    def test_policy_absent_or_stale_is_not_promoted(self):
        event = normalize_php_upload_denial(self.evidence(loaded=False), "r", "t")
        self.assertFalse(event["payload"]["app_sandbox_loaded_at_sample"])
        event = normalize_php_upload_denial(self.evidence(status_time="2026-11-25T11:40:00Z"), "r", "t")
        self.assertFalse(event["payload"]["policy_context_timely"])

    def test_unrelated_errors_are_ignored(self):
        evidence = self.evidence()
        evidence["apache_error_line"] = "[Wed Nov 25 11:32:29.044129 2026] [php:warn] unrelated"
        self.assertIsNone(normalize_php_upload_denial(evidence, "r", "t"))


if __name__ == "__main__":
    unittest.main()
