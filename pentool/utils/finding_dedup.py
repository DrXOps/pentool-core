"""Run-scoped finding identity and dedup helpers (SCANNER-W5 B1).

Findings are deduplicated only when they are true duplicates: the key keeps the
report identity ``(type, url, parameter, payload)`` plus the distinctions the
scanner engine itself preserves — finding ``name``, HTTP method (from
``request_raw``) and, for OAST findings, the interaction id from ``evidence``.
Without those, distinct OAST callbacks (same redacted capture URL/prefix/query)
and GET-vs-POST findings on one URL would silently collapse into one.
"""

from __future__ import annotations

import re
from typing import Any, Iterable

FindingKey = tuple[str, str, str, str, str, str, str]


def _field(finding: Any, name: str) -> str:
    if isinstance(finding, dict):
        value = finding.get(name, "")
    else:
        value = getattr(finding, name, "")
    return "" if value is None else str(value)


def _method(finding: Any) -> str:
    raw = _field(finding, "request_raw").strip()
    if raw:
        token = raw.split(" ", 1)[0].upper()
        if token:
            return token
    return _field(finding, "method").upper()


def _oast_id(finding: Any) -> str:
    explicit = _field(finding, "oast_id")
    if explicit:
        return explicit
    if _field(finding, "type").lower() != "oast":
        return ""
    match = re.search(r"\bid=([^\s;]+)", _field(finding, "evidence"))
    return match.group(1) if match else ""


def finding_key(finding: Any) -> FindingKey:
    """True-duplicate identity: report fields + name + method + OAST interaction id."""
    return (
        _field(finding, "type"),
        _field(finding, "url"),
        _field(finding, "parameter"),
        _field(finding, "payload"),
        _field(finding, "name"),
        _method(finding),
        _oast_id(finding),
    )


def dedupe_findings(findings: Iterable[Any]) -> list[Any]:
    """Drop true duplicate findings (same key), preserving first occurrence order."""
    seen: set[FindingKey] = set()
    unique: list[Any] = []
    for finding in findings:
        key = finding_key(finding)
        if key in seen:
            continue
        seen.add(key)
        unique.append(finding)
    return unique
