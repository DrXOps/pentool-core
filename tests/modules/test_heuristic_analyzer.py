"""Heuristic scorer stays deterministic/local; no model or network calls."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

pytest.importorskip("pentool.modules.scanner")


def test_get_heuristic_analyzer_returns_heuristic_even_with_api_key(monkeypatch) -> None:
    monkeypatch.setenv("PENTOOL_AI_KEY", "sk-test-not-a-real-key")
    monkeypatch.delenv("PENTOOL_AI_DISABLED", raising=False)
    from pentool.modules.scanner.heuristic_analyzer import (
        HeuristicAnalysisResult,
        HeuristicScorer,
        get_heuristic_analyzer,
    )

    analyzer = get_heuristic_analyzer()
    assert isinstance(analyzer, HeuristicScorer)
    result = analyzer.score(
        SimpleNamespace(
            id=1,
            evidence="uid=0(root) gid=0(root)",
            payload=";id",
            type="rce",
            name="RCE",
            parameter="cmd",
        )
    )
    assert isinstance(result, HeuristicAnalysisResult)
