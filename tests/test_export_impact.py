"""Bugcrowd and DefectDojo share one severity impact mapping from export._base."""

from __future__ import annotations

import csv
import io
import json

import pytest

from pentool.export import FindingData, ReportData
from pentool.export._base import severity_impact

EXPECTED = {
    "critical": "Complete compromise of confidentiality, integrity, and availability",
    "high": "Significant impact on data security or system availability",
    "medium": "Moderate security impact under specific conditions",
    "low": "Minor security concern, limited impact",
    "info": "Informational issue",
    "weird": "Informational issue",
    "CRITICAL": "Complete compromise of confidentiality, integrity, and availability",
}


@pytest.mark.parametrize(("severity", "expected"), EXPECTED.items())
def test_severity_impact_mapping(severity: str, expected: str) -> None:
    assert severity_impact(severity) == expected


def test_bugcrowd_and_defectdojo_use_the_shared_impact() -> None:
    from pentool.export.bugcrowd import BugcrowdExporter
    from pentool.export.defectdojo import DefectDojoExporter

    findings = [FindingData(title=f"F-{sev}", severity=sev, url="http://t.test/") for sev in EXPECTED]
    report = ReportData(target="t.test", findings=findings)

    rows = list(csv.reader(io.StringIO(BugcrowdExporter().export(report))))
    bugcrowd_impacts = {row[0]: row[7] for row in rows[1:]}
    defectdojo = json.loads(DefectDojoExporter().export(report))
    dd_impacts = {item["title"]: item["impact"] for item in defectdojo["findings"]}

    for sev in EXPECTED:
        assert bugcrowd_impacts[f"F-{sev}"] == severity_impact(sev)
        assert dd_impacts[f"F-{sev}"] == severity_impact(sev)
