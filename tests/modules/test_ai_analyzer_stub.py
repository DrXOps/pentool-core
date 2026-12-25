"""Heuristic scorer stays deterministic/local; the LLM analyzer was removed."""

from __future__ import annotations

import pytest

pytest.importorskip("pentool.modules.scanner")


def test_get_ai_analyzer_returns_heuristic_even_with_api_key(monkeypatch) -> None:
    monkeypatch.setenv("PENTOOL_AI_KEY", "sk-test-not-a-real-key")
    monkeypatch.delenv("PENTOOL_AI_DISABLED", raising=False)
    from pentool.modules.scanner.ai_analyzer import HeuristicScorer, get_ai_analyzer

    analyzer = get_ai_analyzer()
    assert isinstance(analyzer, HeuristicScorer)
