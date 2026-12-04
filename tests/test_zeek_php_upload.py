import unittest

from defensa_azul.attacks import correlate_php_executable_uploads
from defensa_azul.zeek_http import normalize_zeek_http


def record(*, uid, timestamp, method, uri, filenames=None, source="172.19.0.5", target="172.19.0.6", status=200):
    return {
        "ts": timestamp,
        "uid": uid,
        "id.orig_h": source,
        "id.resp_h": target,
        "method": method,
        "uri": uri,
        "status_code": status,
        "orig_filenames": filenames or [],
    }


class ZeekPhpUploadTests(unittest.TestCase):
    def test_php_upload_and_fetch_are_distinct_findings(self):
        upload = normalize_zeek_http(record(
            uid="upload-1", timestamp="2026-11-24T16:26:41.684462Z",
            method="POST", uri="/submit.php", filenames=["proof.php"], status=201,
        ), "run-1", target_ip="172.19.0.6", target_id="php-target01")
        fetch = normalize_zeek_http(record(
            uid="fetch-1", timestamp="2026-11-24T16:26:41.702462Z",
            method="GET", uri="/uploads/random-proof.php", status=200,
        ), "run-1", target_ip="172.19.0.6", target_id="php-target01")
        findings = correlate_php_executable_uploads([upload, fetch], "run-1")
        self.assertEqual(
            ["php_executable_upload_attempt", "php_upload_fetch_observed"],
            [item["payload"]["attack_type"] for item in findings],
        )
        self.assertEqual([upload["event_id"], fetch["event_id"]], findings[1]["evidence_ids"])
        self.assertEqual(fetch["time"], findings[1]["time"])
        self.assertFalse(findings[1]["payload"]["execution_confirmed"])
        self.assertFalse(findings[1]["payload"]["block_confirmed"])
        self.assertEqual(findings, correlate_php_executable_uploads([fetch, upload], "run-1"))

    def test_scope_plain_text_other_source_and_late_fetch(self):
        upload = normalize_zeek_http(record(
            uid="upload-1", timestamp="2026-11-24T16:26:41Z",
            method="POST", uri="/submit.php", filenames=["proof.php"], status=403,
        ), "run-1", target_ip="172.19.0.6", target_id="php-target01")
        other_source = normalize_zeek_http(record(
            uid="fetch-1", timestamp="2026-11-24T16:26:42Z",
            method="GET", uri="/uploads/proof.php", source="172.19.0.9",
        ), "run-1", target_ip="172.19.0.6", target_id="php-target01")
        late = normalize_zeek_http(record(
            uid="fetch-2", timestamp="2026-11-24T16:29:42Z",
            method="GET", uri="/uploads/proof.php",
        ), "run-1", target_ip="172.19.0.6", target_id="php-target01")
        findings = correlate_php_executable_uploads([upload, other_source, late], "run-1")
        self.assertEqual(1, len(findings))
        self.assertEqual(403, findings[0]["payload"]["upload_http_status"])
        self.assertFalse(findings[0]["payload"]["block_confirmed"])
        self.assertIsNone(normalize_zeek_http(record(
            uid="wrong-target", timestamp="2026-11-24T16:26:41Z",
            method="POST", uri="/submit.php", filenames=["proof.php"], target="172.19.0.3",
        ), "run-1", target_ip="172.19.0.6", target_id="php-target01"))
        plain = normalize_zeek_http(record(
            uid="plain", timestamp="2026-11-24T16:26:41Z",
            method="POST", uri="/submit.php", filenames=["note.txt"],
        ), "run-1", target_ip="172.19.0.6", target_id="php-target01")
        self.assertEqual([], correlate_php_executable_uploads([plain], "run-1"))


if __name__ == "__main__":
    unittest.main()
