import unittest
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from defensa_azul.splunk_exporter import collector_url, send_hec_batch


class SplunkExporterTests(unittest.TestCase):
    def test_batch_sends_two_hec_envelopes_in_one_request(self):
        captured = []

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                captured.append((self.path, self.headers.get("Authorization"),
                                 self.rfile.read(int(self.headers["Content-Length"])).decode()))
                body = b'{"text":"Success","code":0}'
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            events = [{"event_id": f"test-{number}", "event_type": "defense.observation.http",
                       "run_id": "batch-test", "payload": {"path": "/"}}
                      for number in (1, 2)]
            send_hec_batch(events, url=f"http://127.0.0.1:{server.server_port}",
                           token="test-token", host="test-host", index="defense")
            self.assertEqual(1, len(captured))
            path, auth, body = captured[0]
            self.assertEqual("/services/collector/event", path)
            self.assertEqual("Splunk test-token", auth)
            decoder = json.JSONDecoder()
            envelopes = []
            while body:
                envelope, consumed = decoder.raw_decode(body)
                envelopes.append(envelope)
                body = body[consumed:]
            self.assertEqual(["test-1", "test-2"],
                             [item["event"]["event_id"] for item in envelopes])
        finally:
            server.shutdown()
            thread.join()
            server.server_close()

    def test_collector_path_is_added_once(self):
        self.assertEqual(
            "https://splunk.example:8088/services/collector/event",
            collector_url("https://splunk.example:8088"),
        )
        self.assertEqual(
            "https://splunk.example:8088/services/collector/event",
            collector_url("https://splunk.example:8088/services/collector/event"),
        )


if __name__ == "__main__":
    unittest.main()
