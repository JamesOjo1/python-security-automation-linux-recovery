"""Deduplicate and prioritize vulnerability scanner findings.

Scanner output (ACAS/Nessus-style exports, container scans, SAST reports)
arrives noisy: the same CVE on forty hosts, duplicates across scans, and
severities that need a work order, not just a list. This module normalizes
JSON or CSV findings into one prioritized queue.
"""

from __future__ import annotations

import csv
import io
import json
from dataclasses import dataclass

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


@dataclass(frozen=True)
class Finding:
    host: str
    plugin_id: str
    title: str
    severity: str
    cve: str = ""
    cvss: float = 0.0

    @property
    def dedupe_key(self) -> tuple:
        # Same check (or same CVE) on the same host is one unit of work,
        # no matter how many scans reported it.
        return (self.host, self.cve or self.plugin_id)


def _normalize(raw: dict) -> Finding:
    severity = str(raw.get("severity", "info")).strip().lower()
    if severity not in SEVERITY_ORDER:
        severity = "info"
    try:
        cvss = float(raw.get("cvss") or 0.0)
    except (TypeError, ValueError):
        cvss = 0.0
    return Finding(
        host=str(raw.get("host", "unknown")).strip(),
        plugin_id=str(raw.get("plugin_id", "")).strip(),
        title=str(raw.get("title", "Untitled finding")).strip(),
        severity=severity,
        cve=str(raw.get("cve", "")).strip().upper(),
        cvss=cvss,
    )


def load_findings_json(text: str) -> list:
    data = json.loads(text)
    if isinstance(data, dict):
        data = data.get("findings", [])
    return [_normalize(item) for item in data]


def load_findings_csv(text: str) -> list:
    reader = csv.DictReader(io.StringIO(text))
    return [_normalize(row) for row in reader]


def dedupe(findings: list) -> list:
    """Collapse duplicates, keeping the highest-CVSS record per key."""
    best: dict = {}
    for finding in findings:
        current = best.get(finding.dedupe_key)
        if current is None or finding.cvss > current.cvss:
            best[finding.dedupe_key] = finding
    return list(best.values())


def prioritize(findings: list) -> list:
    """Work order: severity first, then CVSS, then host for stable output."""
    return sorted(
        dedupe(findings),
        key=lambda f: (SEVERITY_ORDER[f.severity], -f.cvss, f.host, f.title),
    )


def triage_summary(findings: list) -> str:
    queue = prioritize(findings)
    counts = {name: 0 for name in SEVERITY_ORDER}
    for finding in queue:
        counts[finding.severity] += 1
    lines = [
        f"Findings in: {len(findings)}  |  after dedupe: {len(queue)}",
        "By severity: "
        + ", ".join(f"{name}={counts[name]}" for name in SEVERITY_ORDER),
        "",
        "Prioritized queue:",
    ]
    for finding in queue:
        cve = f" [{finding.cve}]" if finding.cve else ""
        lines.append(
            f"  {finding.severity.upper():8s} CVSS {finding.cvss:4.1f}  "
            f"{finding.host:20s} {finding.title}{cve}"
        )
    return "\n".join(lines)
