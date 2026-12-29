"""Tests for the canonical OAST capture-token pattern (pentool.utils.oast_tokens)."""

from __future__ import annotations

from pentool.utils.oast_tokens import OAST_CAPTURE_PATH_RE


def test_capture_path_segment_matched_case_insensitively() -> None:
    match = OAST_CAPTURE_PATH_RE.search("https://x.test/api/collab/OAST/C/abc123?p=rce")
    assert match is not None
    assert match.group(1) == "/OAST/C/"
    assert match.group(2) == "abc123"


def test_export_uses_the_canonical_pattern() -> None:
    from pentool.export import _base

    assert _base._OAST_CAPTURE_PATH_RE is OAST_CAPTURE_PATH_RE
