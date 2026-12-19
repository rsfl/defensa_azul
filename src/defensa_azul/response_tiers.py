"""Three bounded response tiers over stored attack evidence."""

from __future__ import annotations

from ipaddress import ip_address
from typing import Any, Iterable


def _at_least(value: Any, threshold: int) -> bool:
    try:
        return int(value) >= threshold
    except (TypeError, ValueError, OverflowError):
        return False


def _confidence_at_least(value: Any, threshold: float) -> bool:
    try:
        score = float(value)
    except (TypeError, ValueError, OverflowError):
        return False
    return threshold <= score <= 1.0


def _private_source(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    try:
        address = ip_address(value)
        return (address.version == 4 and address.is_private and not address.is_loopback
                and not address.is_link_local and not address.is_multicast
                and not address.is_unspecified)
    except (TypeError, ValueError):
        return False


def classify_response_tier(attack: dict[str, Any]) -> int:
    """1: policy block, 2: second-agent decision, 3: monitor and alert."""
    payload = attack.get("payload", {})
    kind = payload.get("attack_type")
    if kind == "coordinated_web_swarm":
        return 2
    if (kind == "post-exploitation-shell"
            and attack.get("target_id") in {"target-web-01", "target-web-05"}
            and isinstance(payload.get("process_context"), dict)
            and payload["process_context"].get("process") in {"sh", "bash", "dash"}
            and payload["process_context"].get("host_pid") is not None
            and payload["process_context"].get("container_name")
            and payload["process_context"].get("container_id")):
        return 1
    if (kind == "web_path_enumeration" and attack.get("target_id") == "nginx-server01"
            and _private_source(payload.get("source_ip"))
            and payload.get("classification_basis") in {
                "target-side-observations", "bounded_kali_lab_evidence_replay"
            }
            and _at_least(payload.get("distinct_values"), 15)
            and _at_least(payload.get("signal_count"), 15)
            and _confidence_at_least(attack.get("confidence"), 0.9)):
        return 1
    return 3


def adjudicate_web_swarm(
    swarm: dict[str, Any], events: Iterable[dict[str, Any]]
) -> dict[str, Any]:
    """Independent evidence check; never approve a blanket or inferred-IP block."""
    if classify_response_tier(swarm) != 2:
        return {"status": "review_required", "reason": "not a web swarm finding", "source_event_ids": []}
    by_id = {str(event.get("event_id")): event for event in events}
    source_ids = swarm.get("evidence_ids", [])
    if not isinstance(source_ids, list) or not 2 <= len(source_ids) <= 8 or len(set(source_ids)) != len(source_ids):
        return {"status": "review_required", "reason": "source finding count is invalid", "source_event_ids": []}
    approved: list[str] = []
    seen_sources: set[str] = set()
    for source_id in source_ids:
        finding = by_id.get(str(source_id))
        if not isinstance(finding, dict) or finding.get("event_type") != "defense.attack.detected":
            break
        payload = finding.get("payload", {})
        source_ip = payload.get("source_ip")
        if not isinstance(source_ip, str):
            break
        if (finding.get("run_id") != swarm.get("run_id")
                or finding.get("target_id") != swarm.get("target_id")
                or payload.get("attack_type") != "web_path_enumeration"
                or not _private_source(source_ip) or source_ip in seen_sources
                or payload.get("classification_basis") not in {
                    "target-side-observations", "bounded_kali_lab_evidence_replay"
                }
                or not _confidence_at_least(finding.get("confidence"), 0.9)
                or not _at_least(payload.get("distinct_values"), 15)
                or not _at_least(payload.get("signal_count"), 15)):
            break
        observation_ids = finding.get("evidence_ids", [])
        if not isinstance(observation_ids, list) or len(observation_ids) < 15:
            break
        paths: set[str] = set()
        for observation_id in observation_ids:
            observation = by_id.get(str(observation_id))
            if (not isinstance(observation, dict)
                    or observation.get("event_type") != "defense.observation.http"
                    or observation.get("target_id") != swarm.get("target_id")
                    or observation.get("run_id") != swarm.get("run_id")
                    or observation.get("payload", {}).get("source_ip") != source_ip):
                break
            path = observation.get("payload", {}).get("path")
            if isinstance(path, str):
                paths.add(path)
        else:
            if len(paths) >= 15:
                approved.append(str(source_id))
                seen_sources.add(source_ip)
                continue
        break
    if len(approved) != len(source_ids):
        return {"status": "review_required", "reason": "source evidence failed independent verification",
                "source_event_ids": []}
    return {"status": "approved", "reason": "distinct source findings have matching HTTP evidence",
            "source_event_ids": approved}
