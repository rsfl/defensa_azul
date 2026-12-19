import importlib.util
import json
import subprocess
import unittest
from pathlib import Path
from unittest.mock import patch


SCRIPT = Path(__file__).resolve().parents[1] / "deploy/linux-agent/defensa-linux-agent.py"
SPEC = importlib.util.spec_from_file_location("defensa_linux_agent", SCRIPT)
AGENT = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(AGENT)


class LinuxAgentTests(unittest.TestCase):
    def test_discovery_is_bounded_and_stable_for_same_host(self):
        first = AGENT.discovery("run-1", "host-a")
        second = AGENT.discovery("run-1", "host-a")
        self.assertEqual(first["event_id"], second["event_id"])
        self.assertEqual("defense.endpoint.discovery", first["event_type"])
        self.assertEqual({"os_family", "os_name", "os_version", "system_role",
                          "architecture", "capabilities", "agent_version"},
                         set(first["payload"]))
        self.assertNotIn("hostname", str(first))

    def test_ssh_auth_is_structured_without_raw_message(self):
        record = {
            "__CURSOR": "s=unique-cursor",
            "__REALTIME_TIMESTAMP": "1795540000000000",
            "MESSAGE": "Failed password for invalid user guest from 172.28.144.1 port 54321 ssh2",
        }
        event = AGENT.parse_auth(record, "shirudo-operator01", "php-study-operator")
        self.assertEqual("defense.endpoint.linux_event", event["event_type"])
        self.assertEqual("failed", event["payload"]["auth_outcome"])
        self.assertEqual("guest", event["payload"]["username"])
        self.assertEqual("172.28.144.1", event["payload"]["source_ip"])
        self.assertNotIn("MESSAGE", str(event))
        self.assertNotIn("54321", str(event))
        self.assertEqual(
            event["event_id"],
            AGENT.parse_auth(record, "shirudo-operator01", "php-study-operator")["event_id"],
        )

    def test_unrecognized_journal_line_is_ignored(self):
        self.assertIsNone(AGENT.parse_auth({"__CURSOR": "x", "MESSAGE": "Server listening"}, "t", "r"))

    def test_ubuntu_26_sshd_session_is_collected(self):
        record = {
            "__CURSOR": "s=ubuntu26",
            "__REALTIME_TIMESTAMP": "1795540000000000",
            "SYSLOG_IDENTIFIER": "sshd-session",
            "MESSAGE": "Accepted password for research from 172.28.144.1 port 54321 ssh2",
        }
        def fake_run(command, **kwargs):
            self.assertEqual(["journalctl", "-u", "ssh"], command[:3])
            return subprocess.CompletedProcess(command, 0, json.dumps(record) + "\n", "")

        with patch.object(AGENT.subprocess, "run", side_effect=fake_run):
            collected = AGENT.journal(None)
        event = AGENT.parse_auth(collected[0], "shirudo-operator02", "php-study-operator02")
        self.assertEqual("accepted", event["payload"]["auth_outcome"])
        self.assertEqual("shirudo-operator02", event["target_id"])


if __name__ == "__main__":
    unittest.main()
