"""Run-scoped finding identity and dedup helpers (SCANNER-W5 B1).

One finding is identified for report/dedup purposes by
``(type, url, parameter, payload)`` — the same key the CLI console and the
JSON report count with, so "Found N finding(s)" always equals the report.
"""

from __future__ import annotations

from typing import Any, Iterable

FindingKey = tuple[str, str, str, str]


def _field(finding: Any, name: str) -> str:
    if isinstance(finding, dict):
        value = finding.get(name, "")
    else:
        value = getattr(finding, name, "")
    return "" if value is None else str(value)


def finding_key(finding: Any) -> FindingKey:
    """Identity of a finding for console/report dedup: type/url/parameter/payload."""
    return (
        _field(finding, "type"),
        _field(finding, "url"),
        _field(finding, "parameter"),
        _field(finding, "payload"),
    )


def dedupe_findings(findings: Iterable[Any]) -> list[Any]:
    """Drop duplicate findings (same key), preserving the first occurrence order."""
    seen: set[FindingKey] = set()
    unique: list[Any] = []
    for finding in findings:
        key = finding_key(finding)
        if key in seen:
            continue
        seen.add(key)
        unique.append(finding)
    return unique
