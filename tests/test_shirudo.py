from __future__ import annotations

import json
import unittest

from defensa_azul.shirudo import normalize_shirudo_otlp


def _attribute(key: str, value: object) -> dict:
    if isinstance(value, bool):
        encoded = {"boolValue": value}
    else:
        encoded = {"stringValue": str(value)}
    return {"key": key, "value": encoded}


def _document(host: str = "linux-server01") -> dict:
    records = [
        {"path": "/usr/bin/curl", "pid": 44, "uid": 1000, "first_seen": "2026-11-24T12:00:00Z"},
        {"path": "/usr/bin/head", "pid": 45, "uid": 0},
    ]
    return {
        "resourceLogs": [{
            "resource": {"attributes": [_attribute("service.name", "shirudo"), _attribute("host.name", host)]},
            "scopeLogs": [{"logRecords": [{
                "eventName": "shirudo.bpf.map.snapshot",
                "timeUnixNano": "1795521605000000000",
                "attributes": [
                    _attribute("shirudo.upatch.name", "kernel-obs"),
                    _attribute("shirudo.map.name", "exec"),
                    _attribute("shirudo.map.truncated", False),
                ],
                "body": {"stringValue": json.dumps({"records": records})},
            }]}],
        }],
    }


class ShirudoIntegrationTests(unittest.TestCase):
    def test_snapshot_is_scoped_idempotent_and_does_not_classify_attack(self) -> None:
        document = _document()
        events = normalize_shirudo_otlp(document, "run-1", {"linux-server01": "linux-target"})
        again = normalize_shirudo_otlp(document, "run-1", {"linux-server01": "linux-target"})
        self.assertEqual(len(events), 2)
        self.assertEqual([event["event_id"] for event in events], [event["event_id"] for event in again])
        self.assertEqual(events[0]["target_id"], "linux-target")
        self.assertEqual(events[0]["event_type"], "defense.observation.shirudo_map")
        self.assertEqual(events[0]["observed_time"], "2026-11-24T12:00:00.000000Z")
        self.assertEqual(events[0]["payload"]["record"]["path"], "/usr/bin/curl")
        self.assertFalse(events[0]["payload"]["attestation_verified"])
        self.assertEqual(normalize_shirudo_otlp(document, "run-1", {"other": "other-target"}), [])

    def test_keepalive_preserves_exact_quoted_body_without_claiming_verification(self) -> None:
        body = '{"verdict":"degraded","boot_id":"boot-1"}'
        document = _document()
        document["resourceLogs"][0]["scopeLogs"][0]["logRecords"] = [{
            "eventName": "shirudo.keepalive",
            "timeUnixNano": "1795521605000000000",
            "attributes": [_attribute("shirudo.quote", "quote-bytes")],
            "body": {"stringValue": body},
        }]
        events = normalize_shirudo_otlp(document, "run-1", {"linux-server01": "linux-target"})
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["payload"]["quoted_body"], body)
        self.assertEqual(events[0]["payload"]["quote"], "quote-bytes")
        self.assertEqual(events[0]["payload"]["verdict"], "degraded")
        self.assertFalse(events[0]["payload"]["attestation_verified"])

    def test_truncated_snapshot_is_not_treated_as_complete_records(self) -> None:
        document = _document()
        document["resourceLogs"][0]["scopeLogs"][0]["logRecords"][0]["attributes"][-1] = _attribute(
            "shirudo.map.truncated", True
        )
        events = normalize_shirudo_otlp(document, "run-1", {"linux-server01": "linux-target"})
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["event_type"], "defense.observation.shirudo_export_gap")
        self.assertEqual(events[0]["payload"]["reason"], "truncated_or_unconfirmed_snapshot")

    def test_otlp_kvlist_body_is_supported(self) -> None:
        document = _document()
        log = document["resourceLogs"][0]["scopeLogs"][0]["logRecords"][0]
        record_value = {"kvlistValue": {"values": [
            _attribute("path", "/usr/bin/curl"),
            {"key": "pid", "value": {"intValue": "44"}},
        ]}}
        records_value = {"arrayValue": {"values": [record_value]}}
        log["body"] = {"kvlistValue": {"values": [{"key": "records", "value": records_value}]}}
        events = normalize_shirudo_otlp(document, "run-1", {"linux-server01": "linux-target"})
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["payload"]["record"], {"path": "/usr/bin/curl", "pid": "44"})

    def test_rejects_non_otlp_document(self) -> None:
        with self.assertRaises(ValueError):
            normalize_shirudo_otlp({"event": "unknown"}, "run-1", {"linux-server01": "linux-target"})
