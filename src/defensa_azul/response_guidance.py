"""Public CIS references for response planning; never a compliance assessment."""

from __future__ import annotations

from typing import Any

from .cis_local import checks_for


NGINX_BENCHMARK = {
    "title": "CIS NGINX Benchmark",
    "version": "3.1.0",
    "url": "https://www.cisecurity.org/benchmark/nginx",
    "assessment_status": "not_assessed",
}


def guidance_for_attack(
    attack: dict[str, Any], *, host_benchmark: dict[str, str] | None = None,
    cis_index: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Map an observed attack to public control metadata and a bounded option.

    The benchmark title is a review pointer, not evidence that the target was
    assessed or that any particular benchmark recommendation requires a block.
    """
    kind = str(attack.get("payload", {}).get("attack_type", ""))
    host_context = {"host_benchmark_reference": dict(host_benchmark)} if host_benchmark else {}
    index = cis_index or {}
    host_checks = checks_for(index, host_benchmark, kind)
    service_checks = checks_for(index, NGINX_BENCHMARK, kind) if kind == "web_path_enumeration" else []
    local_checks = {"benchmark_checks_to_review": host_checks + service_checks} if host_checks or service_checks else {}
    if kind == "web_path_enumeration":
        return {
            "benchmark_reference": dict(NGINX_BENCHMARK),
            "cis_control": {
                "id": "CIS Controls v8.1 13.10",
                "url": "https://www.cisecurity.org/controls/cis-controls-navigator",
                "name": "Perform Application Layer Filtering",
            },
            "candidate_action": "nginx_http_source_block",
            "reason": "Repeated paths from one attributed source may justify a temporary, source-scoped HTTP deny.",
            "basis": "public_control_metadata_and_local_attack_evidence",
            **host_context,
            **local_checks,
        }
    if kind == "port_enumeration":
        return {
            "cis_control": {
                "id": "CIS Controls v8.1 4.4",
                "url": "https://www.cisecurity.org/controls/cis-controls-navigator",
                "name": "Implement and Manage a Firewall on Servers",
            },
            "candidate_action": "increase_capture",
            "reason": "Review service exposure and collect more evidence before selecting a source-scoped firewall rule.",
            "basis": "public_control_metadata_and_local_attack_evidence",
            **host_context,
            **local_checks,
        }
    return {"candidate_action": "increase_capture", "basis": "local_attack_evidence",
            **host_context, **local_checks}
