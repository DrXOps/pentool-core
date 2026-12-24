"""ScanService must import without the PRO scanner_api and fail clearly when PRO scan is requested."""

from __future__ import annotations

import os
import subprocess
import sys
import textwrap
from pathlib import Path

CORE_ROOT = Path(__file__).resolve().parents[2]

_SCRIPT = textwrap.dedent(
    """
    import asyncio
    import sys

    BLOCKED = "pentool.api.scanner_api"

    class ProBlocker:
        def find_spec(self, fullname, path=None, target=None):
            if fullname == BLOCKED or fullname.startswith(BLOCKED + "."):
                raise ImportError(f"blocked PRO module: {fullname}")
            return None

    sys.meta_path.insert(0, ProBlocker())

    import pentool.api as api

    assert api.SCANNER_AVAILABLE is False

    from pentool.services.scan_service import (
        SCANNER_PRO_REQUIRED_MSG,
        Finding,
        ScanConfig,
        ScannerAPI,
        ScanService,
    )

    assert Finding is not None and ScannerAPI is not None

    service = ScanService(scanner_api=None, spider_api=None)
    try:
        asyncio.run(service.run(ScanConfig(targets=["https://example.test"])))
    except RuntimeError as exc:
        assert str(exc) == SCANNER_PRO_REQUIRED_MSG, str(exc)
        assert "PRO feature" in str(exc), str(exc)
    else:
        raise AssertionError("expected a clear PRO error when the active scan is requested")

    print("OK: scan_service imported without PRO; PRO scan rejected with clear error")
    """
)


def test_scan_service_imports_without_pro_scanner_api() -> None:
    env = os.environ.copy()
    existing = env.get("PYTHONPATH", "")
    parts = [str(CORE_ROOT), *[part for part in existing.split(os.pathsep) if part]]
    env["PYTHONPATH"] = os.pathsep.join(parts)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    result = subprocess.run(
        [sys.executable, "-c", _SCRIPT],
        cwd=str(CORE_ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert result.returncode == 0, (
        f"no-PRO scan_service subprocess failed:\nSTDOUT:\n{result.stdout}\nSTDERR:\n{result.stderr}"
    )
    assert "OK: scan_service imported without PRO" in result.stdout
    assert "PRO scan rejected with clear error" in result.stdout
