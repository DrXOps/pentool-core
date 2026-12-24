"""M14 contract: pentool-core imports without any TUI dependencies.

Runs a subprocess with a ``sys.meta_path`` blocker for textual, pyarrow, rich,
textual_fastdatatable and pyperclip, imports a broad set of core modules, and
fails if any blocked dependency is loaded or a core module tries to import it.
"""

from __future__ import annotations

import os
import subprocess
import sys
import textwrap
from pathlib import Path

CORE_ROOT = Path(__file__).resolve().parents[1]

_BLOCKED = ("textual", "textual_fastdatatable", "pyarrow", "rich", "pyperclip")

_SCRIPT = textwrap.dedent(
    """
    import importlib
    import sys

    BLOCKED = {blocked!r}

    class TuiBlocker:
        def find_spec(self, fullname, path=None, target=None):
            if fullname.split(".")[0] in BLOCKED:
                raise ImportError(f"blocked TUI dependency: {{fullname}}")
            return None

    sys.meta_path.insert(0, TuiBlocker())

    modules = [
        "pentool",
        "pentool.core.config",
        "pentool.core.features",
        "pentool.core.license",
        "pentool.core.db_schema",
        "pentool.core.plugin_manager",
        "pentool.utils.parser",
        "pentool.utils.lightpanda",
        "pentool.utils.http_client",
        "pentool.services.ai.gateway",
        "pentool.services.ai.provider",
        "pentool.services.ai.factory",
        "pentool.services.ai.prompts",
        "pentool.services.tech_detector",
        "pentool.services.project_settings",
        "pentool.services.proxy_service",
        "pentool.api.spider_api",
        "pentool.api.proxy_api",
        "pentool.storage.http_storage",
        "pentool.storage.base_sqlite_storage",
        "pentool.modules.spider",
        "pentool.modules.intruder",
        "pentool.modules.decoder",
        "pentool.modules.comparer",
        "pentool.export.html",
        "pentool.proxy.client",
    ]
    for name in modules:
        importlib.import_module(name)

    loaded = sorted(name for name in sys.modules if name.split(".")[0] in BLOCKED)
    if loaded:
        raise AssertionError(f"blocked TUI modules were imported: {{loaded}}")

    try:
        importlib.import_module("textual")
    except ImportError:
        pass
    else:
        raise AssertionError("the TUI blocker did not block textual")

    print(f"OK: imported {{len(modules)}} core modules; blocked TUI modules loaded: 0")
    """
)


def test_core_modules_import_without_tui_dependencies() -> None:
    env = os.environ.copy()
    existing = env.get("PYTHONPATH", "")
    parts = [str(CORE_ROOT), *[part for part in existing.split(os.pathsep) if part]]
    env["PYTHONPATH"] = os.pathsep.join(parts)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    result = subprocess.run(
        [sys.executable, "-c", _SCRIPT.format(blocked=_BLOCKED)],
        cwd=str(CORE_ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert result.returncode == 0, (
        f"core-without-TUI subprocess failed:\nSTDOUT:\n{result.stdout}\nSTDERR:\n{result.stderr}"
    )
    assert "OK: imported" in result.stdout
    assert "blocked TUI modules loaded: 0" in result.stdout
