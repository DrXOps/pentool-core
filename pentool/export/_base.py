"""Base classes and data structures for the export subsystem.

Separated from __init__.py to avoid circular imports:
  __init__ → markdown → __init__ (bad)
  __init__ → markdown → _base (good)
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from pentool.utils.oast_tokens import OAST_CAPTURE_PATH_RE

# Capture path segment: /oast/c/<token>. The token is a secret and must never
# leak into exported reports; legacy/raw findings may still carry it.
_OAST_CAPTURE_PATH_RE = OAST_CAPTURE_PATH_RE
_OAST_REDACTED = "[redacted]"

# Finding fields that may contain a capture URL/token and must be redacted.
_OAST_REDACTED_FIELDS = (
    "title",
    "url",
    "parameter",
    "payload",
    "evidence",
    "description",
    "remediation",
    "request_raw",
    "response_raw",
    "type",
)


def redact_oast_token(value: object, token: str | None = None) -> str:
    """Return *value* as text with OAST capture tokens redacted.

    The collaborator capture URL embeds a secret token in the path segment
    ``/oast/c/<token>``.  Exporters must never leak it, so that segment is
    replaced with ``/oast/c/[redacted]``.  When *token* is given, bare
    occurrences of that token are redacted as well.
    """
    if value is None:
        return ""
    text = str(value)
    if token:
        text = text.replace(token, _OAST_REDACTED)
    return _OAST_CAPTURE_PATH_RE.sub(rf"\1{_OAST_REDACTED}", text)


#: Leading characters that make Excel/LibreOffice treat a CSV cell as a formula (CWE-1236).
_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def sanitize_csv_cell(value: object) -> str:
    """Neutralise spreadsheet formula injection while preserving the original text."""
    text = "" if value is None else str(value)
    if text.startswith(_CSV_FORMULA_PREFIXES):
        return "'" + text
    return text


def severity_impact(severity: str) -> str:
    """Human-readable impact statement shared by Bugcrowd and DefectDojo exporters."""
    sev = severity.lower()
    if sev == "critical":
        return "Complete compromise of confidentiality, integrity, and availability"
    if sev == "high":
        return "Significant impact on data security or system availability"
    if sev == "medium":
        return "Moderate security impact under specific conditions"
    if sev == "low":
        return "Minor security concern, limited impact"
    return "Informational issue"


@dataclass
class FindingData:
    """Normalised finding — one discovered vulnerability.

    This is an exporter-agnostic representation.  Convert from the PRO
    scanner_api.Finding or from any other source via ``from_finding``.
    """

    title: str
    severity: str  # critical | high | medium | low | info
    url: str
    cwe: int | None = None
    cvss: float | None = None
    parameter: str = ""
    payload: str = ""
    evidence: str = ""
    description: str = ""
    remediation: str = ""
    confidence: str = "firm"  # firm | tentative | weak
    request_raw: str = ""
    response_raw: str = ""
    type: str = ""  # sqli, xss, lfi, …
    timestamp: str = ""

    def __post_init__(self) -> None:
        self.redact_oast()

    def redact_oast(self) -> "FindingData":
        """Strip OAST capture tokens from every text field in place."""
        for name in _OAST_REDACTED_FIELDS:
            value = getattr(self, name)
            if isinstance(value, str):
                setattr(self, name, redact_oast_token(value))
        return self

    @classmethod
    def from_finding(cls, finding: Any) -> "FindingData":
        """Build from PRO scanner_api.Finding (or any object with same attrs)."""
        ts = getattr(finding, "timestamp", None)
        if hasattr(ts, "isoformat"):
            ts = ts.isoformat()
        elif ts is None:
            ts = datetime.now(timezone.utc).isoformat()
        cwe_str = getattr(finding, "cwe", "") or ""
        try:
            cwe = int(cwe_str.replace("CWE-", ""))
        except (ValueError, TypeError):
            cwe = None
        ai_confidence = getattr(finding, "ai_confidence", 1.0)
        if ai_confidence is None:
            ai_confidence = 1.0
        try:
            ai_confidence = float(ai_confidence)
        except (TypeError, ValueError):
            ai_confidence = 1.0
        return cls(
            title=getattr(finding, "name", getattr(finding, "title", "")),
            severity=getattr(finding, "severity", "info"),
            url=getattr(finding, "url", ""),
            cwe=cwe,
            cvss=getattr(finding, "cvss_score", None) or None,
            parameter=getattr(finding, "parameter", ""),
            payload=getattr(finding, "payload", ""),
            evidence=getattr(finding, "evidence", ""),
            description=getattr(finding, "description", ""),
            remediation=getattr(finding, "remediation", ""),
            confidence=_confidence(ai_confidence),
            request_raw=getattr(finding, "request_raw", ""),
            response_raw=getattr(finding, "response_raw", ""),
            type=getattr(finding, "type", ""),
            timestamp=ts,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "title": self.title,
            "severity": self.severity,
            "url": self.url,
            "cwe": self.cwe,
            "cvss": self.cvss,
            "parameter": self.parameter,
            "payload": self.payload,
            "evidence": self.evidence,
            "description": self.description,
            "remediation": self.remediation,
            "confidence": self.confidence,
            "request_raw": self.request_raw,
            "response_raw": self.response_raw,
            "type": self.type,
            "timestamp": self.timestamp,
        }


def _confidence(confidence: float) -> str:
    if confidence >= 0.9:
        return "firm"
    if confidence >= 0.5:
        return "tentative"
    return "weak"


@dataclass
class ReportData:
    """Full report payload passed to every exporter."""

    target: str
    findings: list[FindingData] = field(default_factory=list)
    summary: dict[str, int] = field(
        default_factory=lambda: {
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "info": 0,
        }
    )
    tool_version: str = ""
    start_time: str = ""
    end_time: str = ""
    scope: list[str] = field(default_factory=list)
    scan_checks: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        if not self.summary or all(v == 0 for v in self.summary.values()):
            self._recalc_summary()

    def _recalc_summary(self) -> None:
        s: dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for f in self.findings:
            sev = f.severity.lower()
            if sev in s:
                s[sev] += 1
        self.summary = s


class BaseExporter(ABC):
    """Every exporter implements ``export(report) → str``."""

    @abstractmethod
    def export(self, report: ReportData) -> str: ...

    def extension(self) -> str:
        """File extension without dot, e.g. ``"md"``, ``"html"``."""
        return "txt"


SEVERITY_EMOJI = {
    "critical": "🔴",
    "high": "🟠",
    "medium": "🟡",
    "low": "🔵",
    "info": "⚪",
}

SEVERITY_COLOR = {
    "critical": "#dc3545",
    "high": "#fd7e14",
    "medium": "#ffc107",
    "low": "#0d6efd",
    "info": "#6c757d",
}
