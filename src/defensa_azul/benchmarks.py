"""Public benchmark metadata only; no CIS assessment content is bundled."""

from __future__ import annotations

from typing import Any


# Titles, versions, and catalog URLs are public metadata. Review periodically.
CATALOG: tuple[dict[str, str], ...] = (
    {"os_family": "linux", "os_name": "ubuntu", "os_version": "22.04", "title": "CIS Ubuntu Linux 22.04 LTS Benchmark",
     "version": "3.0.0", "url": "https://www.cisecurity.org/benchmark/ubuntu_linux"},
    {"os_family": "linux", "os_name": "ubuntu", "os_version": "24.04", "title": "CIS Ubuntu Linux 24.04 LTS Benchmark",
     "version": "2.0.0", "url": "https://www.cisecurity.org/benchmark/ubuntu_linux"},
    {"os_family": "windows", "os_name": "windows_server", "os_version": "2022", "title": "CIS Microsoft Windows Server 2022 Benchmark",
     "version": "5.1.0", "url": "https://www.cisecurity.org/benchmark/microsoft_windows_server"},
    {"os_family": "windows", "os_name": "windows_server", "os_version": "2025", "title": "CIS Microsoft Windows Server 2025 Benchmark",
     "version": "2.1.1", "url": "https://www.cisecurity.org/benchmark/microsoft_windows_server"},
)


def match_benchmark(facts: dict[str, Any]) -> dict[str, str] | None:
    """Select exact OS family/version metadata; do not claim compliance."""
    name = facts.get("os_name")
    version = facts.get("os_version")
    for item in CATALOG:
        if (item["os_family"] == facts.get("os_family") and
                item["os_name"] == name and item["os_version"] == version):
            return {
                "title": item["title"], "version": item["version"], "url": item["url"],
                "assessment_status": "not_assessed",
            }
    return None
