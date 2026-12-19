"""Verify operator-supplied CIS PDFs and build a small local review index.

Requires pypdf for this one-time import. PDF content and generated index stay
local; the repository stores only this importer and paraphrased check summaries.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

from pypdf import PdfReader


# Each control was manually selected for defensive review and is verified on
# the indicated PDF page at import time. These are not compliance findings.
DOCUMENTS = (
    {
        "file": "CIS_Ubuntu_Linux_22.04_LTS_Benchmark_v3.0.0.pdf",
        "title": "CIS Ubuntu Linux 22.04 LTS Benchmark", "version": "3.0.0",
        "controls": (
            ("4.1.2", 468, "Verify the host firewall service is active", ("port_enumeration",)),
            ("4.1.3", 471, "Review the default inbound firewall policy", ("port_enumeration",)),
        ),
    },
    {
        "file": "CIS_Ubuntu_Linux_24.04_LTS_Benchmark_v2.0.0.pdf",
        "title": "CIS Ubuntu Linux 24.04 LTS Benchmark", "version": "2.0.0",
        "controls": (
            ("4.1.2", 520, "Verify the host firewall service is active", ("port_enumeration",)),
            ("4.1.3", 523, "Review the default inbound firewall policy", ("port_enumeration",)),
        ),
    },
    {
        "file": "CIS_Microsoft_Windows_11_Enterprise_Benchmark_v5.1.1.pdf",
        "title": "CIS Microsoft Windows 11 Enterprise Benchmark", "version": "5.1.1",
        "controls": (
            ("9.1.1", 371, "Verify the Domain firewall is enabled", ("port_enumeration",)),
            ("9.1.2", 373, "Review the default inbound firewall policy", ("port_enumeration",)),
            ("9.1.4", 377, "Verify the Domain firewall logging path", ("port_enumeration",)),
        ),
    },
    {
        "file": "CIS_Microsoft_Windows_Server_2022_Benchmark_v5.1.0.pdf",
        "title": "CIS Microsoft Windows Server 2022 Benchmark", "version": "5.1.0",
        "controls": (
            ("9.1.1", 325, "Verify the Domain firewall is enabled", ("port_enumeration",)),
            ("9.1.2", 327, "Review the default inbound firewall policy", ("port_enumeration",)),
            ("9.1.4", 331, "Verify the Domain firewall logging path", ("port_enumeration",)),
        ),
    },
    {
        "file": "CIS_NGINX_Benchmark_v3.1.0_(DEU_GER).pdf",
        "title": "CIS NGINX Benchmark", "version": "3.1.0",
        "controls": (
            ("3.2", 78, "Verify access logging for the service", ("web_path_enumeration",)),
            ("5.1.1", 125, "Review IP access rules for sensitive locations", ("web_path_enumeration",)),
            ("5.2.5", 145, "Review rate limits on sensitive endpoints", ("web_path_enumeration",)),
        ),
    },
)


def build(downloads: Path) -> dict:
    documents = []
    for specification in DOCUMENTS:
        path = downloads / specification["file"]
        if not path.is_file():
            continue
        reader = PdfReader(path)
        first_page = " ".join((reader.pages[0].extract_text() or "").split())
        if specification["title"] not in first_page or f"v{specification['version']}" not in first_page:
            raise ValueError(f"title or version mismatch: {path.name}")
        controls = []
        for control_id, page, summary, topics in specification["controls"]:
            if page > len(reader.pages) or control_id not in (reader.pages[page - 1].extract_text() or ""):
                raise ValueError(f"control {control_id} not found on page {page} of {path.name}")
            controls.append({"id": control_id, "page": page, "summary": summary,
                             "topics": list(topics)})
        documents.append({"title": specification["title"], "version": specification["version"],
                          "source_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                          "controls": controls})
    return {"schema_version": 1, "documents": documents}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--downloads", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if not args.output.parent.is_dir():
        raise SystemExit("output directory must already exist")
    index = build(args.downloads)
    if not index["documents"]:
        raise SystemExit("no matching CIS PDF files found")
    temporary = args.output.with_suffix(args.output.suffix + ".tmp")
    temporary.write_text(json.dumps(index, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    temporary.replace(args.output)
    print(f"Verified {len(index['documents'])} benchmark PDFs and indexed "
          f"{sum(len(doc['controls']) for doc in index['documents'])} review checks")


if __name__ == "__main__":
    main()
