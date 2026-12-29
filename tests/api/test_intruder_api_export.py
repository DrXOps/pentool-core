"""Tests for IntruderAPI.export_csv (backend-178).

`export_csv(path)` without an attack id must keep exporting the current
in-memory attack. `export_csv(path, attack_id=...)` must export exactly that
attack's results from the project DB — never the results of whatever attack
happens to be held in memory — and return False (without writing a file) when
that attack has no results.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import MagicMock

import pytest
import pytest_asyncio

from pentool.modules.intruder import IntruderResult


def _make_result(attack_id: str, request_number: int, payload: str) -> IntruderResult:
    return IntruderResult(
        id=f"{attack_id}-{request_number}",
        attack_id=attack_id,
        request_number=request_number,
        payload_values=[payload],
        request_raw=f"GET /{payload} HTTP/1.1\r\nHost: a.test\r\n\r\n",
        response_raw="HTTP/1.1 200 OK\r\n\r\nok",
        response_status=200,
        response_length=2,
        response_time_ms=5,
        error=None,
        timestamp=datetime.now(timezone.utc),
    )


@pytest_asyncio.fixture
async def db_path(tmp_path: Path) -> str:
    from pentool.core.db_schema import init_db

    path = str(tmp_path / "project.db")
    await init_db(path)
    return path


@pytest_asyncio.fixture
async def api(db_path: str):
    from pentool.api.intruder_api import IntruderAPI

    obj = IntruderAPI(db_path=db_path)
    await obj.save_result(_make_result("attack-1", 1, "alpha"))
    await obj.save_result(_make_result("attack-1", 2, "beta"))
    await obj.save_result(_make_result("attack-2", 1, "gamma"))
    yield obj
    await obj.close()


class TestExportCsvByAttackId:
    @pytest.mark.asyncio
    async def test_exports_only_requested_attack_from_db(self, api, tmp_path: Path) -> None:
        first = tmp_path / "attack-1.csv"
        second = tmp_path / "attack-2.csv"

        assert api.export_csv(str(first), attack_id="attack-1") is True
        assert api.export_csv(str(second), attack_id="attack-2") is True

        text1 = first.read_text(encoding="utf-8")
        assert "alpha" in text1
        assert "beta" in text1
        assert "gamma" not in text1
        assert "Payloads" in text1

        text2 = second.read_text(encoding="utf-8")
        assert "gamma" in text2
        assert "alpha" not in text2
        assert "beta" not in text2

    @pytest.mark.asyncio
    async def test_ignores_current_in_memory_attack(self, api, tmp_path: Path) -> None:
        # A different attack is currently loaded in memory — exporting attack-1
        # by id must not leak the in-memory attack's rows (backend-178).
        in_memory = MagicMock()
        in_memory.attack_id = "attack-2"
        in_memory.results = [_make_result("attack-2", 99, "in-memory-only")]
        api._attack = in_memory

        out = tmp_path / "attack-1.csv"
        assert api.export_csv(str(out), attack_id="attack-1") is True
        text = out.read_text(encoding="utf-8")
        assert "alpha" in text
        assert "beta" in text
        assert "in-memory-only" not in text
        in_memory.export_csv.assert_not_called()

    @pytest.mark.asyncio
    async def test_unknown_attack_returns_false_and_writes_nothing(self, api, tmp_path: Path) -> None:
        out = tmp_path / "missing.csv"
        assert api.export_csv(str(out), attack_id="no-such-attack") is False
        assert not out.exists()

    @pytest.mark.asyncio
    async def test_falls_back_to_matching_in_memory_attack(self, tmp_path: Path) -> None:
        from pentool.api.intruder_api import IntruderAPI

        local = IntruderAPI(db_path=None)
        attack = MagicMock()
        attack.attack_id = "attack-mem"
        attack.results = [_make_result("attack-mem", 1, "memory-row")]

        def _write(path: str) -> None:
            Path(path).write_text("memory-row\n", encoding="utf-8")

        attack.export_csv.side_effect = _write
        local._attack = attack

        out = tmp_path / "mem.csv"
        assert local.export_csv(str(out), attack_id="attack-mem") is True
        assert "memory-row" in out.read_text(encoding="utf-8")

        mismatch = tmp_path / "mismatch.csv"
        assert local.export_csv(str(mismatch), attack_id="other-attack") is False
        assert not mismatch.exists()

    @pytest.mark.asyncio
    async def test_no_db_no_attack_returns_false(self, tmp_path: Path) -> None:
        from pentool.api.intruder_api import IntruderAPI

        local = IntruderAPI(db_path=None)
        out = tmp_path / "none.csv"
        assert local.export_csv(str(out), attack_id="attack-1") is False
        assert not out.exists()


class TestExportCsvBackwardCompatibility:
    def test_without_attack_id_uses_current_attack(self, tmp_path: Path) -> None:
        from pentool.api.intruder_api import IntruderAPI

        api = IntruderAPI(db_path=None)
        attack = MagicMock()
        api._attack = attack
        out = tmp_path / "current.csv"
        assert api.export_csv(str(out)) is True
        attack.export_csv.assert_called_once_with(str(out))

    def test_without_attack_id_and_no_attack_returns_false(self, tmp_path: Path) -> None:
        from pentool.api.intruder_api import IntruderAPI

        api = IntruderAPI(db_path=None)
        out = tmp_path / "none.csv"
        assert api.export_csv(str(out)) is False
        assert not out.exists()
