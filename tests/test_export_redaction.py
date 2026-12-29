"""FX-SEC-2: OAST capture tokens are redacted from FindingData and every exporter."""

from __future__ import annotations

import pytest

TOKEN = "SECRETTOKEN"
CAPTURE = f"https://oast.example/oast/c/{TOKEN}"
REDACTED_CAPTURE = "https://oast.example/oast/c/[redacted]"
FINDING_FIELDS = (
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
EXPORTERS = ("markdown", "html", "hackerone", "bugcrowd", "defectdojo")


def _exporter(name: str):
    if name == "markdown":
        from pentool.export import MarkdownExporter

        return MarkdownExporter()
    if name == "html":
        from pentool.export import HtmlExporter

        return HtmlExporter()
    if name == "hackerone":
        from pentool.export.hackerone import HackerOneExporter

        return HackerOneExporter()
    if name == "bugcrowd":
        from pentool.export.bugcrowd import BugcrowdExporter

        return BugcrowdExporter()
    if name == "defectdojo":
        from pentool.export.defectdojo import DefectDojoExporter

        return DefectDojoExporter()
    raise AssertionError(f"unknown exporter: {name}")


class TestRedactOastToken:
    def test_capture_path_token_redacted(self) -> None:
        from pentool.export import redact_oast_token

        assert redact_oast_token(CAPTURE) == REDACTED_CAPTURE

    def test_query_and_fragment_preserved(self) -> None:
        from pentool.export import redact_oast_token

        out = redact_oast_token(f"{CAPTURE}?a=1#frag")
        assert out == f"{REDACTED_CAPTURE}?a=1#frag"
        assert TOKEN not in out

    def test_case_insensitive_path(self) -> None:
        from pentool.export import redact_oast_token

        out = redact_oast_token(f"http://x/OAST/C/{TOKEN}")
        assert TOKEN not in out
        assert "[redacted]" in out

    def test_none_becomes_empty_string(self) -> None:
        from pentool.export import redact_oast_token

        assert redact_oast_token(None) == ""

    def test_bare_token_redacted_when_token_given(self) -> None:
        from pentool.export import redact_oast_token

        out = redact_oast_token(f"header x-oast: {TOKEN} (and {CAPTURE})", token=TOKEN)
        assert TOKEN not in out
        assert out.count("[redacted]") == 2

    def test_bare_token_untouched_without_token_hint(self) -> None:
        from pentool.export import redact_oast_token

        assert redact_oast_token(f"plain {TOKEN}") == f"plain {TOKEN}"

    def test_idempotent(self) -> None:
        from pentool.export import redact_oast_token

        once = redact_oast_token(CAPTURE, token=TOKEN)
        twice = redact_oast_token(once, token=TOKEN)
        assert once == twice == REDACTED_CAPTURE


class TestFindingDataRedaction:
    def _raw_finding(self):
        from pentool.export import FindingData

        return FindingData(
            title=f"Finding {CAPTURE}",
            severity="high",
            url=f"http://example.com/?next={CAPTURE}",
            parameter=f"param {CAPTURE}",
            payload=f"payload {CAPTURE}",
            evidence=f"evidence {CAPTURE}",
            description=f"description {CAPTURE}",
            remediation=f"remediation {CAPTURE}",
            request_raw=f"GET /?x={CAPTURE} HTTP/1.1",
            response_raw=f"HTTP/1.1 200 OK\r\n\r\n{CAPTURE}",
            type=f"oast{CAPTURE}",
        )

    def test_raw_finding_fields_are_redacted_on_construction(self) -> None:
        finding = self._raw_finding()
        for field in FINDING_FIELDS:
            value = getattr(finding, field)
            assert TOKEN not in value, field
            assert "[redacted]" in value, field
        assert TOKEN not in str(finding.to_dict())

    def test_late_mutation_is_redacted_by_redact_oast_and_idempotent(self) -> None:
        from pentool.export import FindingData

        finding = FindingData(title="ok", severity="low", url="http://example.com/")
        finding.evidence = f"late {CAPTURE}"
        assert finding.redact_oast() is finding
        assert TOKEN not in finding.evidence
        snapshot = finding.to_dict()
        finding.redact_oast()
        assert finding.to_dict() == snapshot


class TestExportersRedactOastToken:
    @pytest.fixture
    def report(self):
        from pentool.export import FindingData, ReportData

        finding = FindingData(
            title=f"Finding {CAPTURE}",
            severity="high",
            url=f"http://example.com/?next={CAPTURE}",
            parameter=f"param {CAPTURE}",
            payload=f"payload {CAPTURE}",
            evidence=f"evidence {CAPTURE}",
            description=f"description {CAPTURE}",
            remediation=f"remediation {CAPTURE}",
            request_raw=f"GET /?x={CAPTURE} HTTP/1.1",
            response_raw=f"HTTP/1.1 200 OK\r\n\r\n{CAPTURE}",
            type=f"oast{CAPTURE}",
        )
        return ReportData(target=f"example.com {CAPTURE}", findings=[finding])

    @pytest.mark.parametrize("exporter_name", EXPORTERS)
    def test_exporter_output_has_no_token_and_has_redaction(self, report, exporter_name: str) -> None:
        output = _exporter(exporter_name).export(report)
        assert TOKEN not in output
        assert "[redacted]" in output

    @pytest.mark.parametrize("exporter_name", EXPORTERS)
    def test_exporter_redacts_fields_mutated_after_construction(self, exporter_name: str) -> None:
        from pentool.export import FindingData, ReportData

        finding = FindingData(title="clean title", severity="low", url="http://example.com/")
        finding.description = f"late description {CAPTURE}"
        finding.evidence = f"late evidence {CAPTURE}"
        finding.request_raw = f"GET /?x={CAPTURE} HTTP/1.1"
        finding.response_raw = f"HTTP/1.1 200 OK\r\n\r\n{CAPTURE}"
        report = ReportData(target="example.com", findings=[finding])

        output = _exporter(exporter_name).export(report)
        assert TOKEN not in output
        assert "[redacted]" in output
