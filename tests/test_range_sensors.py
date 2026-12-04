import unittest

from defensa_azul.range_sensors import (
    normalize_range_linux_auth,
    normalize_range_nginx,
    normalize_range_zeek_conn,
)


class RangeSensorTests(unittest.TestCase):
    def test_zeek_connection_is_scoped_and_retry_stable(self):
        record = {
            "ts": "2026-11-25T20:00:00.123456Z", "uid": "C-range-1",
            "id.orig_h": "172.19.0.5", "id.resp_h": "172.19.0.3",
            "id.resp_p": 80, "proto": "tcp", "conn_state": "SF",
        }
        event = normalize_range_zeek_conn(record, "run-1", target_ip="172.19.0.3", target_id="nginx-server01")
        self.assertEqual("defense.observation.network", event["event_type"])
        self.assertEqual("172.19.0.5", event["payload"]["source_ip"])
        self.assertEqual(80, event["payload"]["destination_port"])
        self.assertEqual("2026-11-25T20:00:00.123456Z", event["observed_time"])
        self.assertEqual(event["event_id"], normalize_range_zeek_conn(
            record, "run-1", target_ip="172.19.0.3", target_id="nginx-server01")["event_id"])
        self.assertIsNone(normalize_range_zeek_conn(
            record, "run-1", target_ip="172.19.0.2", target_id="linux-server01"))

    def test_nginx_strips_query_and_offsets_make_distinct_events(self):
        record = {
            "source_key": "nginx-access:inode-1", "offset": 100,
            "line": '172.19.0.5 - - [25/Nov/2026:20:00:01 +0000] "GET /admin?token=secret HTTP/1.1" 404 157 "-" "curl/8"',
        }
        first = normalize_range_nginx(record, "run-1", target_id="nginx-server01")
        self.assertEqual("/admin", first["payload"]["path"])
        self.assertNotIn("secret", str(first["payload"]))
        self.assertEqual("2026-11-25T20:00:01.000000Z", first["observed_time"])
        second = normalize_range_nginx({**record, "offset": 200}, "run-1", target_id="nginx-server01")
        self.assertNotEqual(first["event_id"], second["event_id"])
        self.assertIsNone(normalize_range_nginx(record, "run-1", target_id="linux-server01"))

    def test_linux_auth_distinguishes_root_success_and_failed_guess(self):
        base = {"source_key": "linux-auth:inode-1", "offset": 3, "year": 2026}
        accepted = normalize_range_linux_auth({
            **base, "line": "Nov 25 20:00:02 linux-server01 sshd[1]: Accepted password for root from 172.19.0.5 port 50123 ssh2"
        }, "run-1", target_id="linux-server01")
        self.assertEqual("accepted", accepted["payload"]["outcome"])
        self.assertEqual("root", accepted["payload"]["user"])
        self.assertEqual("none", accepted["payload"]["command_visibility"])
        failed = normalize_range_linux_auth({
            **base, "offset": 4,
            "line": "Nov 25 20:00:03 linux-server01 sshd[1]: Failed password for invalid user test from 172.19.0.5 port 50124 ssh2"
        }, "run-1", target_id="linux-server01")
        self.assertEqual("failed", failed["payload"]["outcome"])
        self.assertEqual("test", failed["payload"]["user"])
        self.assertIsNone(normalize_range_linux_auth({
            **base, "line": "Nov 25 20:00:02 other-host sshd[1]: Accepted password for root from 172.19.0.5 port 50123 ssh2"
        }, "run-1", target_id="linux-server01"))


if __name__ == "__main__":
    unittest.main()
