"""Public benchmark metadata only; no CIS assessment content is bundled."""

from __future__ import annotations

from typing import Any, Iterable


# Titles, versions, and catalog URLs are public metadata. Review periodically.
CATALOG: tuple[dict[str, str], ...] = (
    {"os_family": "linux", "os_name": "ubuntu", "os_version": "22.04", "title": "CIS Ubuntu Linux 22.04 LTS Benchmark",
     "version": "3.0.0", "url": "https://www.cisecurity.org/benchmark/ubuntu_linux"},
    {"os_family": "linux", "os_name": "ubuntu", "os_version": "24.04", "title": "CIS Ubuntu Linux 24.04 LTS Benchmark",
     "version": "2.0.0", "url": "https://www.cisecurity.org/benchmark/ubuntu_linux"},
    {"os_family": "windows", "os_name": "windows_server", "os_version": "2022", "title": "CIS Microsoft Windows Server 2022 Benchmark",
     "version": "5.1.0", "url": "https://www.cisecurity.org/benchmark/microsoft_windows_server"},
    {"os_family": "windows", "os_name": "windows_desktop", "os_version": "11", "os_edition": "enterprise",
     "title": "CIS Microsoft Windows 11 Enterprise Benchmark", "version": "5.1.1",
     "url": "https://www.cisecurity.org/benchmark/microsoft_windows_desktop"},
    {"os_family": "windows", "os_name": "windows_server", "os_version": "2025", "title": "CIS Microsoft Windows Server 2025 Benchmark",
     "version": "2.1.1", "url": "https://www.cisecurity.org/benchmark/microsoft_windows_server"},
)


def match_benchmark(facts: dict[str, Any]) -> dict[str, str] | None:
    """Select exact OS family/version metadata; do not claim compliance."""
    name = facts.get("os_name")
    version = facts.get("os_version")
    for item in CATALOG:
        if (item["os_family"] == facts.get("os_family") and
                item["os_name"] == name and item["os_version"] == version and
                ("os_edition" not in item or item["os_edition"] == facts.get("os_edition"))):
            return {
                "title": item["title"], "version": item["version"], "url": item["url"],
                "assessment_status": "not_assessed",
            }
    return None


def benchmark_for_target(
    events: Iterable[dict[str, Any]], *, target_id: str, run_id: str | None = None
) -> dict[str, str] | None:
    """Resolve a host's exact benchmark from its latest discovery in this run.

    Endpoint inventory is a reference hint, never an assessment or permission
    to change that host's policy.
    """
    discoveries = [
        event for event in events
        if event.get("event_type") == "defense.endpoint.discovery"
        and event.get("target_id") == target_id
        and isinstance(event.get("payload"), dict)
    ]
    if not discoveries:
        return None
    same_run = [event for event in discoveries if event.get("run_id") == run_id] if run_id else []
    if same_run:
        discoveries = same_run
    latest = max(discoveries, key=lambda event: int(event.get("integrity", {}).get("sequence", 0)))
    reference = match_benchmark(latest["payload"])
    if reference is None:
        return None
    return {**reference, "source_event_id": str(latest.get("event_id", "")),
            "source_trust": "endpoint_self_reported"}
