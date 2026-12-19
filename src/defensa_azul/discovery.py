"""Turn endpoint self-reports into reviewable, observe-only policy drafts."""

from __future__ import annotations

from hashlib import sha256
from typing import Any, Iterable

from .benchmarks import match_benchmark
from .cis_local import checks_for
from .models import AuditEvent


DISCOVERY_TYPE = "defense.endpoint.discovery"
CANDIDATE_TYPE = "defense.policy.candidate"
SUPPORTED_SYSTEMS = {"linux", "windows"}


def validate_discovery(event: dict[str, Any]) -> dict[str, Any]:
    """Accept a small inventory contract; never accept policy from an endpoint."""
    if event.get("event_type") != DISCOVERY_TYPE:
        raise ValueError("event is not endpoint discovery")
    for key in ("event_id", "run_id"):
        value = event.get(key)
        if not isinstance(value, str) or not 1 <= len(value) <= 128:
            raise ValueError(f"{key} is required for idempotent discovery")
    target_id = event.get("target_id")
    if not isinstance(target_id, str) or not 1 <= len(target_id) <= 128:
        raise ValueError("target_id is required")
    payload = event.get("payload")
    if not isinstance(payload, dict) or set(payload) - {
        "os_family", "architecture", "capabilities", "agent_version", "os_name", "os_version", "os_edition", "system_role"
    }:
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
    for key in ("os_name", "os_version", "os_edition", "system_role"):
        value = payload.get(key)
        if value is not None and (not isinstance(value, str) or not 1 <= len(value) <= 64):
            raise ValueError(f"{key} must be a short string")
    return payload


def draft_from_discovery(event: dict[str, Any],
                         cis_index: dict[str, Any] | None = None) -> dict[str, Any]:
    """Build a conservative draft from one validated endpoint report."""
    facts = validate_discovery(event)
    capability_recommendations = {
        "ssh_auth_events": "Review SSH authentication detections and source allowlists.",
        "windows_security_events": "Review Windows logon detections and event collection scope.",
    }
    recommendations = [
        capability_recommendations[name] for name in facts["capabilities"]
        if name in capability_recommendations
    ]
    benchmark = match_benchmark(facts)
    benchmark_checks = checks_for(cis_index or {}, benchmark)
    if benchmark:
        recommendations.append(
            "Run an authorized CIS assessment for the matched host profile before proposing control changes."
        )
    return {
        "status": "review_required",
        "target_id": event["target_id"],
        "source_event_id": event["event_id"],
        "source_trust": "endpoint_self_reported",
        "observed": {
            "os_family": facts["os_family"],
            "architecture": facts["architecture"],
            "capabilities": facts["capabilities"],
            "agent_version": facts["agent_version"],
            "os_name": facts.get("os_name"),
            "os_version": facts.get("os_version"),
            "os_edition": facts.get("os_edition"),
            "system_role": facts.get("system_role"),
        },
        "benchmark_reference": benchmark,
        "benchmark_checks_to_review": benchmark_checks,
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


def candidate_event(discovery: dict[str, Any],
                    cis_index: dict[str, Any] | None = None) -> dict[str, Any]:
    """Create an idempotent audit event; endpoint claims never become authority."""
    draft = draft_from_discovery(discovery, cis_index)
    identity = f"{discovery['run_id']}\0{discovery['target_id']}\0{discovery['event_id']}"
    event = AuditEvent(
        event_type=CANDIDATE_TYPE,
        actor={"type": "gateway", "id": "policy-drafter"},
        payload=draft,
        run_id=discovery["run_id"],
        target_id=discovery["target_id"],
        evidence_ids=[discovery["event_id"]],
    ).to_dict()
    event["event_id"] = "policy-candidate-" + sha256(identity.encode()).hexdigest()
    return event


def suggest_policy(events: Iterable[dict[str, Any]], run_id: str, target_id: str,
                   cis_index: dict[str, Any] | None = None) -> dict[str, Any]:
    """Return the latest reviewed-source draft without activating it."""
    reports = [
        event for event in events
        if event.get("run_id") == run_id and event.get("target_id") == target_id
        and event.get("event_type") == DISCOVERY_TYPE
    ]
    if not reports:
        raise ValueError("no endpoint discovery report for target")
    latest = max(reports, key=lambda event: int(event.get("integrity", {}).get("sequence", 0)))
    return draft_from_discovery(latest, cis_index)
