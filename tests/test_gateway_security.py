import json
import os
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from defensa_azul.event_store import JsonlEventStore
from defensa_azul.gateway import GatewayHandler


class GatewaySecurityTests(unittest.TestCase):
    def setUp(self):
        self.old_range_nginx = os.environ.get("DEFENSA_RANGE_NGINX_IP")
        self.old_range_linux = os.environ.get("DEFENSA_RANGE_LINUX_IP")
        os.environ["DEFENSA_RANGE_NGINX_IP"] = "172.19.0.3"
        os.environ["DEFENSA_RANGE_LINUX_IP"] = "172.19.0.2"
        self.directory = tempfile.TemporaryDirectory()
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), GatewayHandler)
        self.server.event_store = JsonlEventStore(Path(self.directory.name) / "events.jsonl")
        self.server.policy_path = Path("policies/global.json")
        self.server.bearer_token = "operator-test-token"
        self.server.endpoint_token = "endpoint-test-token"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        for name, old in (("DEFENSA_RANGE_NGINX_IP", self.old_range_nginx),
                          ("DEFENSA_RANGE_LINUX_IP", self.old_range_linux)):
            if old is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = old
        self.server.shutdown()
        self.thread.join()
        self.server.server_close()
        self.directory.cleanup()

    def request(self, path, token, body=None):
        request = Request(f"http://127.0.0.1:{self.server.server_port}{path}",
                          data=json.dumps(body).encode() if body is not None else None,
                          headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
        try:
            with urlopen(request, timeout=3) as response:
                return response.status, json.load(response)
        except HTTPError as error:
            with error:
                return error.code, json.load(error)

    def test_endpoint_cannot_forge_policy_events_or_submit_proposals(self):
        for event_type in ("defense.decision", "defense.proposal", "defense.policy.candidate"):
            body = {"event_type": event_type, "actor": {"id": "forged"},
                    "payload": {"status": "allowed"}, "run_id": "run"}
            for token in ("endpoint-test-token", "operator-test-token"):
                self.assertEqual(403, self.request("/v1/events", token, body)[0])
        self.assertEqual(403, self.request("/v1/proposals", "endpoint-test-token", {})[0])
        self.assertEqual([], list(self.server.event_store.read()))

    def test_endpoint_permissions_and_ingestion_redaction(self):
        self.assertEqual(403, self.request("/v1/events", "endpoint-test-token")[0])
        self.assertEqual(401, self.request("/v1/events", "wrong-token")[0])
        self.assertEqual(200, self.request("/v1/actions?run_id=r&target_id=t", "endpoint-test-token")[0])
        body = {"event_type": "defense.endpoint.heartbeat", "actor": {"id": "host"},
                "payload": {"api_key": "example-secret"}, "run_id": "r"}
        status, event = self.request("/v1/events", "endpoint-test-token", body)
        self.assertEqual(201, status)
        self.assertEqual("[REDACTED]", event["payload"]["api_key"])

    def test_endpoint_retry_does_not_duplicate_event(self):
        body = {"event_id": "stable-heartbeat-1", "event_type": "defense.endpoint.heartbeat",
                "actor": {"id": "host"}, "payload": {}, "run_id": "r"}
        self.assertEqual(201, self.request("/v1/events", "endpoint-test-token", body)[0])
        self.assertEqual(200, self.request("/v1/events", "endpoint-test-token", body)[0])
        self.assertEqual(1, len(list(self.server.event_store.read())))

    def test_linux_endpoint_event_is_allowed_and_deduplicated(self):
        body = {"event_id": "linux-ssh-test-1", "event_type": "defense.endpoint.linux_event",
                "actor": {"type": "sensor", "id": "defensa-linux-agent"},
                "payload": {"sensor": "sshd", "auth_outcome": "failed", "source_ip": "192.0.2.1"},
                "run_id": "php-study-operator", "target_id": "shirudo-operator01"}
        self.assertEqual(201, self.request("/v1/events", "endpoint-test-token", body)[0])
        self.assertEqual(200, self.request("/v1/events", "endpoint-test-token", body)[0])
        self.assertEqual(1, len(self.server.event_store.read()))

    def test_target_bound_endpoint_cannot_impersonate_another_host(self):
        self.server.endpoint_tokens = {"host-a": "a" * 32, "host-b": "b" * 32}
        self.server.endpoint_token = ""
        body = {
            "event_id": "discovery-host-a-1",
            "event_type": "defense.endpoint.discovery",
            "actor": {"type": "sensor", "id": "defensa-linux-agent"},
            "payload": {"os_family": "linux", "architecture": "x86_64",
                        "capabilities": ["ssh_auth_events"], "agent_version": "0.1.0"},
            "run_id": "r", "target_id": "host-b",
        }
        self.assertEqual(403, self.request("/v1/events", "a" * 32, body)[0])
        self.assertEqual(403, self.request("/v1/actions?run_id=r&target_id=host-b", "a" * 32)[0])
        self.assertEqual(401, self.request("/v1/events", "endpoint-test-token", body)[0])
        body["target_id"] = "host-a"
        self.assertEqual(201, self.request("/v1/events", "a" * 32, body)[0])
        events = self.server.event_store.read()
        self.assertEqual(["defense.endpoint.discovery", "defense.policy.candidate"],
                         [event["event_type"] for event in events])
        self.assertEqual("observe", events[1]["payload"]["policy_draft"]["mode"])
        body["payload"]["mode"] = "enforce"
        self.assertEqual(400, self.request("/v1/events", "a" * 32, body)[0])

    def test_operator_proposal_still_runs_through_policy(self):
        proposal = json.loads(Path("examples/proposal.json").read_text(encoding="utf-8"))
        status, decision = self.request("/v1/proposals", "operator-test-token", proposal)
        self.assertEqual(201, status)
        self.assertEqual("denied", decision["payload"]["status"])
        self.assertEqual(["defense.proposal", "defense.decision"],
                         [event["event_type"] for event in self.server.event_store.read()])

    def test_scoped_zeek_http_live_ingestion_is_operator_only_and_idempotent(self):
        path = "/v1/sensors/zeek-http?run_id=php-preflight&target_ip=172.19.0.6&target_id=php-target01"
        record = {
            "ts": "2026-11-24T16:41:32.084929Z", "uid": "C-test-php",
            "id.orig_h": "172.19.0.5", "id.resp_h": "172.19.0.6",
            "method": "POST", "uri": "/upload", "status_code": 201,
        }
        self.assertEqual(403, self.request(path, "endpoint-test-token", record)[0])
        self.assertEqual(201, self.request(path, "operator-test-token", record)[0])
        self.assertEqual(200, self.request(path, "operator-test-token", record)[0])
        self.assertEqual(1, len(list(self.server.event_store.read())))
        event = self.server.event_store.read()[0]
        self.assertEqual("defense.observation.http", event["event_type"])
        self.assertEqual("php-target01", event["target_id"])

        record["id.resp_h"] = "192.0.2.10"
        self.assertEqual(400, self.request(path, "operator-test-token", record)[0])
        self.assertEqual(1, len(list(self.server.event_store.read())))

    def test_shirudo_php_denial_ingestion_is_scoped_and_operator_only(self):
        path = "/v1/sensors/shirudo-php-denial?run_id=php-test&target_id=shirudo-casedrop01"
        body = {
            "apache_error_line": (
                "[Wed Nov 25 11:32:29.044129 2026] [php:warn] [pid 32865:tid 32865] "
                "[client 127.0.0.1:46498] PHP Warning:  "
                "move_uploaded_file(/var/www/html/uploads/ab1a15fc2de7-proof.php): "
                "Failed to open stream: Permission denied in /var/www/html/submit.php on line 29"
            ),
            "shirudo_status": {"status": "ok", "upatches_loaded": [{"name": "app-sandbox"}]},
            "status_time": "2026-11-25T11:32:40Z",
            "destination_exists": False,
        }
        self.assertEqual(403, self.request(path, "endpoint-test-token", body)[0])
        self.assertEqual(201, self.request(path, "operator-test-token", body)[0])
        self.assertEqual(200, self.request(path, "operator-test-token", body)[0])
        event = self.server.event_store.read()[0]
        self.assertEqual("defense.observation.linux_permission_denied", event["event_type"])
        self.assertEqual("correlated_not_native", event["payload"]["attribution"])
        self.assertEqual(1, len(self.server.event_store.read()))

    def test_zeek_batch_preserves_transactions_and_rejects_mixed_scope(self):
        path = "/v1/sensors/zeek-http?run_id=php-burst&target_ip=172.19.0.6&target_id=php-target01"
        base = {"ts": "2026-11-24T16:41:32.084929Z", "uid": "Ckeepalive123",
                "id.orig_h": "172.19.0.5", "id.resp_h": "172.19.0.6",
                "method": "GET", "uri": "/index.php", "status_code": 200}
        batch = [{**base, "trans_depth": depth} for depth in range(1, 4)]
        self.assertEqual(403, self.request(path, "endpoint-test-token", batch)[0])
        status, result = self.request(path, "operator-test-token", batch)
        self.assertEqual((201, 3, 0), (status, result["created"], result["duplicates"]))
        status, result = self.request(path, "operator-test-token", batch)
        self.assertEqual((200, 0, 3), (status, result["created"], result["duplicates"]))
        self.assertEqual(3, len(self.server.event_store.read()))
        status, result = self.request(path, "operator-test-token", [
            {**base, "trans_depth": 4}, {**base, "trans_depth": 4}])
        self.assertEqual((201, 1, 1), (status, result["created"], result["duplicates"]))
        self.assertEqual([], self.server.event_store.verify())
        mixed = [{**base, "trans_depth": 4}, {**base, "trans_depth": 5, "id.resp_h": "192.0.2.10"}]
        self.assertEqual(400, self.request(path, "operator-test-token", mixed)[0])
        self.assertEqual(4, len(self.server.event_store.read()))

    def test_range_routes_require_operator_and_reject_mixed_scope(self):
        path = "/v1/sensors/range-zeek-conn?run_id=range-test&target_id=nginx-server01&target_ip=172.19.0.3"
        record = {"ts": "2026-11-25T20:00:00Z", "uid": "C-range-test",
                  "id.orig_h": "172.19.0.5", "id.resp_h": "172.19.0.3",
                  "id.resp_p": 80, "proto": "tcp"}
        self.assertEqual(403, self.request(path, "endpoint-test-token", record)[0])
        self.assertEqual(400, self.request(path.replace("172.19.0.3", "172.19.0.2"),
                                           "operator-test-token", record)[0])
        self.assertEqual(201, self.request(path, "operator-test-token", record)[0])
        self.assertEqual(200, self.request(path, "operator-test-token", record)[0])
        self.assertEqual(400, self.request(path, "operator-test-token", [
            record, {**record, "uid": "C-range-other", "id.resp_h": "172.19.0.2"}])[0])

        nginx = "/v1/sensors/range-nginx-access?run_id=range-test&target_id=nginx-server01"
        line = {"source_key": "nginx:1", "offset": 0,
                "line": '172.19.0.5 - - [25/Nov/2026:20:00:01 +0000] "GET /a HTTP/1.1" 404 157 "-" "curl"'}
        self.assertEqual(201, self.request(nginx, "operator-test-token", line)[0])
        linux = "/v1/sensors/range-linux-auth?run_id=range-test&target_id=linux-server01"
        auth = {"source_key": "auth:1", "offset": 0, "year": 2026,
                "line": "Nov 25 20:00:02 linux-server01 sshd[1]: Accepted password for labuser from 172.19.0.5 port 50123 ssh2"}
        self.assertEqual(201, self.request(linux, "operator-test-token", auth)[0])
        self.assertEqual(3, len(self.server.event_store.read()))
