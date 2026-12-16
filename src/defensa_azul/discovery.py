"""Turn endpoint self-reports into reviewable, observe-only policy drafts."""

from __future__ import annotations

from typing import Any, Iterable


DISCOVERY_TYPE = "defense.endpoint.discovery"
SUPPORTED_SYSTEMS = {"linux", "windows"}


def validate_discovery(event: dict[str, Any]) -> dict[str, Any]:
    """Accept a small inventory contract; never accept policy from an endpoint."""
    if event.get("event_type") != DISCOVERY_TYPE:
        raise ValueError("event is not endpoint discovery")
    target_id = event.get("target_id")
    if not isinstance(target_id, str) or not 1 <= len(target_id) <= 128:
        raise ValueError("target_id is required")
    payload = event.get("payload")
    if not isinstance(payload, dict) or set(payload) - {"os_family", "architecture", "capabilities", "agent_version"}:
        raise ValueError("discovery contains unsupported fields")
    if payload.get("os_family") not in SUPPORTED_SYSTEMS:
        raise ValueError("unsupported os_family")
    architecture = payload.get("architecture")
    if not isinstance(architecture, str) or not 1 <= len(architecture) <= 64:
        raise ValueError("architecture is required")
    capabilities = payload.get("capabilities")
    if not isinstance(capabilities, list) or len(capabilities) > 32 or any(
        not isinstance(item, str) or not 1 <= len(item) <= 64 for item in capabilities
    ):
        raise ValueError("capabilities must be a short list of names")
    if len(set(capabilities)) != len(capabilities):
        raise ValueError("capabilities must be unique")
    version = payload.get("agent_version")
    if not isinstance(version, str) or not 1 <= len(version) <= 64:
        raise ValueError("agent_version is required")
    return payload


def suggest_policy(events: Iterable[dict[str, Any]], run_id: str, target_id: str) -> dict[str, Any]:
    """Produce a candidate from the latest reported facts, without activating it."""
    reports = [
        event for event in events
        if event.get("run_id") == run_id and event.get("target_id") == target_id
        and event.get("event_type") == DISCOVERY_TYPE
    ]
    if not reports:
        raise ValueError("no endpoint discovery report for target")
    latest = max(reports, key=lambda event: int(event.get("integrity", {}).get("sequence", 0)))
    facts = validate_discovery(latest)
    capability_recommendations = {
        "ssh_auth_events": "Review SSH authentication detections and source allowlists.",
        "windows_security_events": "Review Windows logon detections and event collection scope.",
    }
    recommendations = [
        capability_recommendations[name] for name in facts["capabilities"]
        if name in capability_recommendations
    ]
    return {
        "status": "review_required",
        "target_id": target_id,
        "source_event_id": latest["event_id"],
        "observed": {
            "os_family": facts["os_family"],
            "architecture": facts["architecture"],
            "capabilities": facts["capabilities"],
            "agent_version": facts["agent_version"],
        },
        "policy_draft": {
            "mode": "observe",
            "allowed_actions": [],
            "minimum_confidence": 1.0,
            "maximum_ttl_seconds": 0,
        },
        "review_notes": recommendations + [
            "Confirm endpoint ownership and identity before onboarding.",
            "Select actions, protected assets, health checks, and rollback independently before enforcement.",
        ],
    }
