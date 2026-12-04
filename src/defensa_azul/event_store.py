from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
from copy import deepcopy
from pathlib import Path
from typing import Any, Iterable

_SEQUENCE_INTEGRITY = re.compile(rb'"integrity":\s*\{[^}]*"sequence":\s*(\d+)')


def _canonical(value: dict[str, Any]) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _content_for_hash(event: dict[str, Any]) -> dict[str, Any]:
    value = deepcopy(event)
    integrity = value.setdefault("integrity", {})
    integrity.pop("event_hash", None)
    return value


def _last_record(handle: Any) -> dict[str, Any] | None:
    """Read the final complete JSONL record without rescanning the event store."""

    handle.seek(0, os.SEEK_END)
    end = handle.tell()
    if end == 0:
        return None
    handle.seek(end - 1)
    if handle.read(1) != b"\n":
        raise ValueError("event store does not end with a newline")
    position = end
    tail = b""
    while position:
        size = min(65536, position)
        position -= size
        handle.seek(position)
        tail = handle.read(size) + tail
        lines = tail.split(b"\n")
        complete = lines[1:] if position else lines
        for line in reversed(complete):
            if line.strip():
                try:
                    return json.loads(line)
                except json.JSONDecodeError as exc:
                    raise ValueError("invalid final JSONL record") from exc
    return None


class JsonlEventStore:
    """Append-only, hash-chained JSONL event store.

    The chain detects accidental edits and basic tampering. For production, sign
    checkpoints and ship copies out of the target account as well.
    """

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def latest_sequence(self) -> int:
        """Return the current sequence without loading the whole audit file."""
        if not self.path.exists():
            return 0
        with self.path.open("rb") as handle:
            fcntl.flock(handle.fileno(), fcntl.LOCK_SH)
            try:
                last = _last_record(handle)
                return int(last["integrity"]["sequence"]) if last else 0
            finally:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)

    def event_ids(self) -> set[str]:
        """Build a deduplication index without retaining every full event."""
        if not self.path.exists():
            return set()
        ids: set[str] = set()
        with self.path.open("rb") as handle:
            fcntl.flock(handle.fileno(), fcntl.LOCK_SH)
            try:
                for line in handle:
                    if line.strip():
                        event_id = json.loads(line).get("event_id")
                        if isinstance(event_id, str):
                            ids.add(event_id)
            finally:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
        return ids

    def append(self, event: dict[str, Any]) -> dict[str, Any]:
        if "event_id" not in event or "event_type" not in event:
            raise ValueError("event_id and event_type are required")

        with self.path.open("a+b") as handle:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
            try:
                previous = _last_record(handle)
                sequence = int(previous["integrity"]["sequence"]) if previous else 0

                enriched = deepcopy(event)
                enriched["integrity"] = {
                    "sequence": sequence + 1,
                    "previous_event_hash": (
                        previous.get("integrity", {}).get("event_hash") if previous else None
                    ),
                }
                enriched["integrity"]["event_hash"] = hashlib.sha256(
                    _canonical(_content_for_hash(enriched))
                ).hexdigest()

                handle.seek(0, os.SEEK_END)
                handle.write((json.dumps(enriched, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8"))
                handle.flush()
                os.fsync(handle.fileno())
                return enriched
            finally:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)

    def append_many(self, events: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
        """Append a bounded batch with one lock and sync, preserving hash order."""
        batch = list(events)
        if not batch:
            return []
        if any("event_id" not in event or "event_type" not in event for event in batch):
            raise ValueError("event_id and event_type are required")
        with self.path.open("a+b") as handle:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
            try:
                previous = _last_record(handle)
                sequence = int(previous["integrity"]["sequence"]) if previous else 0
                previous_hash = previous.get("integrity", {}).get("event_hash") if previous else None
                enriched = []
                lines = []
                for event in batch:
                    sequence += 1
                    item = deepcopy(event)
                    item["integrity"] = {"sequence": sequence, "previous_event_hash": previous_hash}
                    item["integrity"]["event_hash"] = hashlib.sha256(
                        _canonical(_content_for_hash(item))
                    ).hexdigest()
                    previous_hash = item["integrity"]["event_hash"]
                    enriched.append(item)
                    lines.append(json.dumps(item, sort_keys=True, ensure_ascii=False) + "\n")
                handle.seek(0, os.SEEK_END)
                handle.write("".join(lines).encode("utf-8"))
                handle.flush()
                os.fsync(handle.fileno())
                return enriched
            finally:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)

    def read(self) -> Iterable[dict[str, Any]]:
        if not self.path.exists():
            return []
        events: list[dict[str, Any]] = []
        with self.path.open("rb") as handle:
            fcntl.flock(handle.fileno(), fcntl.LOCK_SH)
            try:
                for line_number, line in enumerate(handle, start=1):
                    if not line.strip():
                        continue
                    try:
                        events.append(json.loads(line))
                    except json.JSONDecodeError as exc:
                        raise ValueError(f"invalid JSONL at line {line_number}") from exc
            finally:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
        return events

    def read_run(self, run_id: str, *, after_sequence: int = 0) -> list[dict[str, Any]]:
        """Load only one run's events from a shared append-only store."""
        if not self.path.exists():
            return []
        marker = json.dumps(run_id, ensure_ascii=False).encode("utf-8")
        needle = b'"run_id": ' + marker
        events = []
        with self.path.open("rb") as handle:
            fcntl.flock(handle.fileno(), fcntl.LOCK_SH)
            try:
                for line in handle:
                    if needle not in line:
                        continue
                    if after_sequence:
                        match = _SEQUENCE_INTEGRITY.search(line)
                        if match and int(match.group(1)) <= after_sequence:
                            continue
                    event = json.loads(line)
                    if (event.get("run_id") == run_id and
                            int(event.get("integrity", {}).get("sequence", 0)) > after_sequence):
                        events.append(event)
            finally:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
        return events

    def read_since(self, sequence: int) -> list[dict[str, Any]]:
        """Load only events after a persisted sequence checkpoint."""
        if not self.path.exists():
            return []
        events = []
        with self.path.open("rb") as handle:
            fcntl.flock(handle.fileno(), fcntl.LOCK_SH)
            try:
                for line in handle:
                    event = json.loads(line)
                    if int(event.get("integrity", {}).get("sequence", 0)) > sequence:
                        events.append(event)
            finally:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
        return events

    def verify(self) -> list[str]:
        issues: list[str] = []
        previous_hash: str | None = None
        expected_sequence = 1
        for event in self.read():
            integrity = event.get("integrity", {})
            actual_hash = integrity.get("event_hash")
            calculated_hash = hashlib.sha256(_canonical(_content_for_hash(event))).hexdigest()
            if integrity.get("sequence") != expected_sequence:
                issues.append(f"sequence {expected_sequence}: unexpected sequence number")
            if integrity.get("previous_event_hash") != previous_hash:
                issues.append(f"sequence {expected_sequence}: previous hash mismatch")
            if actual_hash != calculated_hash:
                issues.append(f"sequence {expected_sequence}: event hash mismatch")
            previous_hash = actual_hash
            expected_sequence += 1
        return issues

