"""Optional local CIS control references generated from operator-supplied PDFs.

Only short, curated check summaries are loaded. This is not a host assessment.
The index lives beside the event store (or at DEFENSA_CIS_INDEX) and is never
required for detection, policy evaluation, or enforcement.
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any


_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_CONTROL_ID = re.compile(r"^\d+(?:\.\d+){1,6}$")


def index_path(event_store_path: Path) -> Path:
    configured = os.environ.get("DEFENSA_CIS_INDEX")
    return Path(configured) if configured else event_store_path.with_name("cis-control-index.json")


def load_index(path: Path) -> dict[str, Any]:
    """Fail closed on missing or malformed local indexes; never return raw PDF text."""
    try:
        if not path.is_file() or path.stat().st_size > 256_000:
            return {}
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(value, dict) or value.get("schema_version") != 1:
        return {}
    documents = value.get("documents")
    if not isinstance(documents, list) or len(documents) > 20:
        return {}
    valid = []
    for document in documents:
        if not isinstance(document, dict):
            continue
        if not all(isinstance(document.get(key), str) and 1 <= len(document[key]) <= 160
                   for key in ("title", "version", "source_sha256")):
            continue
        if not _SHA256.fullmatch(document["source_sha256"]):
            continue
        controls = document.get("controls")
        if not isinstance(controls, list) or len(controls) > 100:
            continue
        accepted = []
        for control in controls:
            if not isinstance(control, dict) or not _CONTROL_ID.fullmatch(str(control.get("id", ""))):
                continue
            if not isinstance(control.get("summary"), str) or not 1 <= len(control["summary"]) <= 160:
                continue
            if not isinstance(control.get("page"), int) or control["page"] < 1:
                continue
            topics = control.get("topics")
            if not isinstance(topics, list) or len(topics) > 8 or any(
                not isinstance(topic, str) or len(topic) > 64 for topic in topics
            ):
                continue
            accepted.append({"id": control["id"], "summary": control["summary"],
                             "page": control["page"], "topics": topics})
        valid.append({"title": document["title"], "version": document["version"],
                      "source_sha256": document["source_sha256"], "controls": accepted})
    return {"schema_version": 1, "documents": valid}


def checks_for(index: dict[str, Any], reference: dict[str, str] | None,
               attack_type: str | None = None) -> list[dict[str, Any]]:
    """Return relevant, unassessed check IDs for one exact benchmark reference."""
    if not reference:
        return []
    for document in index.get("documents", []):
        if document["title"] == reference.get("title") and document["version"] == reference.get("version"):
            controls = document["controls"]
            if attack_type:
                controls = [item for item in controls if attack_type in item["topics"]]
            return [{"id": item["id"], "summary": item["summary"], "page": item["page"],
                     "source_sha256": document["source_sha256"], "assessment_status": "not_assessed"}
                    for item in controls[:5]]
    return []
