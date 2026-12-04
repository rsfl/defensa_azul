import json
import tempfile
import unittest
from pathlib import Path

from defensa_azul.event_store import JsonlEventStore
from defensa_azul.models import AuditEvent


class EventStoreTests(unittest.TestCase):
    def test_batch_append_keeps_hash_chain_with_single_append(self):
        with tempfile.TemporaryDirectory() as directory:
            store = JsonlEventStore(Path(directory) / "events.jsonl")
            first = AuditEvent(event_type="defense.finding", actor={"id": "test"},
                               payload={}, run_id="batch-test").to_dict()
            store.append(first)
            batch = [AuditEvent(event_type="defense.finding", actor={"id": "test"},
                                payload={"number": number}, run_id="batch-test").to_dict()
                     for number in (2, 3, 4)]
            appended = store.append_many(batch)
            self.assertEqual([2, 3, 4], [item["integrity"]["sequence"] for item in appended])
            self.assertEqual([], store.verify())

    def test_run_and_sequence_reads_skip_shared_history(self):
        with tempfile.TemporaryDirectory() as directory:
            store = JsonlEventStore(Path(directory) / "events.jsonl")
            rows = [AuditEvent(event_type="defense.finding", actor={"id": "test"},
                               payload={}, run_id=run_id).to_dict()
                    for run_id in ("old-run", "new-run", "new-run")]
            store.append_many(rows)
            self.assertEqual(3, store.latest_sequence())
            self.assertEqual({row["event_id"] for row in rows}, store.event_ids())
            self.assertEqual([2, 3], [event["integrity"]["sequence"]
                                      for event in store.read_run("new-run")])
            self.assertEqual([3], [event["integrity"]["sequence"]
                                   for event in store.read_run("new-run", after_sequence=2)])
            self.assertEqual([2, 3], [event["integrity"]["sequence"]
                                      for event in store.read_since(1)])

    def test_append_and_verify_hash_chain(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "events.jsonl"
            store = JsonlEventStore(path)
            for index in range(2):
                event = AuditEvent(
                    event_type="defense.finding",
                    actor={"type": "agent", "id": "test"},
                    payload={"index": index},
                    run_id="run-test",
                )
                store.append(event.to_dict())
            self.assertEqual([], store.verify())
            events = list(store.read())
            self.assertEqual(1, events[0]["integrity"]["sequence"])
            self.assertEqual(events[0]["integrity"]["event_hash"], events[1]["integrity"]["previous_event_hash"])

    def test_tamper_is_detected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "events.jsonl"
            store = JsonlEventStore(path)
            event = AuditEvent(
                event_type="defense.finding",
                actor={"type": "agent", "id": "test"},
                payload={"value": "original"},
                run_id="run-test",
            )
            store.append(event.to_dict())
            value = json.loads(path.read_text())
            value["payload"]["value"] = "changed"
            path.write_text(json.dumps(value) + "\n")
            self.assertTrue(store.verify())

    def test_append_after_large_final_record_preserves_chain(self):
        with tempfile.TemporaryDirectory() as directory:
            store = JsonlEventStore(Path(directory) / "events.jsonl")
            for value in ("x" * 70000, "next"):
                store.append(AuditEvent(
                    event_type="defense.finding",
                    actor={"type": "agent", "id": "test"},
                    payload={"value": value},
                    run_id="run-test",
                ).to_dict())
            self.assertEqual([], store.verify())
            self.assertEqual([1, 2], [event["integrity"]["sequence"] for event in store.read()])

    def test_append_rejects_incomplete_final_record(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "events.jsonl"
            store = JsonlEventStore(path)
            store.append(AuditEvent(
                event_type="defense.finding",
                actor={"type": "agent", "id": "test"},
                payload={},
                run_id="run-test",
            ).to_dict())
            with path.open("ab") as handle:
                handle.write(b'{"partial":')
            with self.assertRaisesRegex(ValueError, "does not end with a newline"):
                store.append(AuditEvent(
                    event_type="defense.finding",
                    actor={"type": "agent", "id": "test"},
                    payload={},
                    run_id="run-test",
                ).to_dict())


if __name__ == "__main__":
    unittest.main()

