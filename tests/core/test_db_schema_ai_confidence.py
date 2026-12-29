"""FX-AI-2: ai_confidence persistence in vulnerabilities + FindingData normalization."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

_AI_COLUMNS = ("ai_confidence", "ai_false_positive", "ai_narrative", "ai_model")


class TestVulnerabilitiesAiColumns:
    @pytest.mark.asyncio
    async def test_new_db_has_ai_columns(self, tmp_path: Path) -> None:
        from pentool.core.db_schema import get_db, init_db

        db_path = str(tmp_path / "test.db")
        await init_db(db_path)

        async with get_db(db_path) as db:
            cursor = await db.execute("PRAGMA table_info(vulnerabilities)")
            cols = {row[1] for row in await cursor.fetchall()}

        assert set(_AI_COLUMNS) <= cols

    @pytest.mark.asyncio
    async def test_ai_columns_have_defaults_on_insert(self, tmp_path: Path) -> None:
        from pentool.core.db_schema import get_db, init_db

        db_path = str(tmp_path / "test.db")
        await init_db(db_path)

        async with get_db(db_path) as db:
            await db.execute(
                "INSERT INTO vulnerabilities (type, host, url) VALUES ('sqli', 'example.com', 'http://example.com/?id=1')"
            )
            await db.commit()
            cursor = await db.execute(
                "SELECT ai_confidence, ai_false_positive, ai_narrative, ai_model FROM vulnerabilities"
            )
            row = await cursor.fetchone()

        assert tuple(row) == (0.0, 0, "", "")

    @pytest.mark.asyncio
    async def test_migration_adds_ai_columns_to_legacy_table(self, tmp_path: Path) -> None:
        import aiosqlite

        from pentool.core.db_schema import get_db, init_db

        db_path = str(tmp_path / "legacy.db")

        # Old schema: no ai_* columns.
        async with aiosqlite.connect(db_path) as db:
            await db.execute(
                """CREATE TABLE vulnerabilities (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    type TEXT NOT NULL,
                    severity TEXT NOT NULL DEFAULT 'info',
                    host TEXT NOT NULL,
                    url TEXT NOT NULL
                )"""
            )
            await db.execute(
                "INSERT INTO vulnerabilities (type, severity, host, url) "
                "VALUES ('xss', 'high', 'old.com', 'http://old.com/x')"
            )
            await db.commit()

        await init_db(db_path)

        async with get_db(db_path) as db:
            cursor = await db.execute("PRAGMA table_info(vulnerabilities)")
            cols = {row[1] for row in await cursor.fetchall()}
            assert set(_AI_COLUMNS) <= cols

            cursor = await db.execute(
                "SELECT type, url, ai_confidence, ai_false_positive, ai_narrative, ai_model FROM vulnerabilities"
            )
            row = await cursor.fetchone()

        assert tuple(row) == ("xss", "http://old.com/x", 0.0, 0, "", "")

    @pytest.mark.asyncio
    async def test_ai_values_roundtrip(self, tmp_path: Path) -> None:
        from pentool.core.db_schema import get_db, init_db

        db_path = str(tmp_path / "test.db")
        await init_db(db_path)

        async with get_db(db_path) as db:
            await db.execute(
                "INSERT INTO vulnerabilities "
                "(type, host, url, ai_confidence, ai_false_positive, ai_narrative, ai_model) "
                "VALUES ('sqli', 'example.com', 'http://example.com/?id=1', ?, ?, ?, ?)",
                (0.83, 1, "likely false positive", "qwen2.5-coder"),
            )
            await db.commit()
            cursor = await db.execute(
                "SELECT ai_confidence, ai_false_positive, ai_narrative, ai_model FROM vulnerabilities"
            )
            row = await cursor.fetchone()

        assert row[0] == pytest.approx(0.83)
        assert row[1] == 1
        assert row[2] == "likely false positive"
        assert row[3] == "qwen2.5-coder"


class TestFindingDataAiConfidence:
    @pytest.mark.parametrize(
        ("ai_confidence", "expected"),
        [
            (None, "firm"),
            ("0.0", "weak"),
            (0.0, "weak"),
            (0.83, "tentative"),
            ("0.83", "tentative"),
            (0.95, "firm"),
            ("not-a-number", "firm"),
        ],
    )
    def test_from_finding_normalizes_ai_confidence(self, ai_confidence, expected: str) -> None:
        from pentool.export import FindingData

        finding = SimpleNamespace(
            name="Test finding",
            severity="high",
            url="http://example.com/",
            ai_confidence=ai_confidence,
        )

        fd = FindingData.from_finding(finding)

        assert fd.confidence == expected

    def test_from_finding_missing_ai_confidence_defaults_to_firm(self) -> None:
        from pentool.export import FindingData

        finding = SimpleNamespace(name="No confidence", severity="low", url="http://example.com/")

        assert FindingData.from_finding(finding).confidence == "firm"
