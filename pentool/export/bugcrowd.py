"""PRO: Bugcrowd-compatible CSV exporter.

Produces a CSV file matching Bugcrowd's submission format columns.
Can be uploaded directly via Bugcrowd's bulk import.
"""

from __future__ import annotations

import csv
import io

from pentool.export import BaseExporter, ReportData, redact_oast_token, sanitize_csv_cell
from pentool.export._base import severity_impact


class BugcrowdExporter(BaseExporter):
    """PRO: export findings as Bugcrowd-compatible CSV.

    Columns:
      Title, Vulnerability Type, URL, Severity, Description,
      Remediation, Proof of Concept, Impact, Reference
    """

    def extension(self) -> str:
        return "csv"

    def export(self, report: ReportData) -> str:
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(
            [
                "Title",
                "Vulnerability Type",
                "URL",
                "Severity",
                "Description",
                "Remediation",
                "Proof of Concept",
                "Impact",
                "Reference",
            ]
        )
        for f in report.findings:
            title = redact_oast_token(f.title)
            cells = [
                title,
                redact_oast_token(f.type or f.title),
                redact_oast_token(f.url),
                f.severity,
                redact_oast_token(f.description),
                redact_oast_token(f.remediation),
                redact_oast_token(f.evidence[:500]) if f.evidence else "",
                severity_impact(f.severity),
                f"https://cwe.mitre.org/data/definitions/{f.cwe}.html" if f.cwe else "",
            ]
            writer.writerow([sanitize_csv_cell(cell) for cell in cells])
        return buf.getvalue()
