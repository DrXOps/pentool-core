"""AI-backend factory and install helpers (local ML sidecar)."""

from __future__ import annotations

import logging
import os
import secrets
import shutil
import socket
from pathlib import Path
from typing import Any

from pentool.core.config import Config
from pentool.services.ai.provider import AIBackend, LocalModelBackend

log = logging.getLogger(__name__)

# Path to LLM models under ~/.pentool/ai/models/
AI_MODELS_DIR = Path.home() / ".pentool" / "ai" / "models"


def _free_port(host: str) -> int:
    """Pick a free local TCP port for the sidecar."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind((host, 0))
        return int(sock.getsockname()[1])


def get_ai(config: Config, _force: bool = False) -> AIBackend | None:
    """Return the configured AI backend, or None when AI is disabled."""
    if not config.ai_enabled and not _force:
        return None

    host = str(getattr(config, "ai_host", "") or "127.0.0.1")
    port = int(getattr(config, "ai_port", 0) or 0)
    if port > 0:
        return LocalModelBackend(
            host=host,
            port=port,
            token=os.environ.get("PENTOOL_ML_TOKEN"),
        )

    model_path = str(getattr(config, "ai_model_path", "") or "") or _find_default_model()
    if not model_path:
        log.warning("AI: модель не найдена, AI-помощник недоступен")
        return None
    chosen_port = _free_port(host)
    token = secrets.token_hex(32)
    cmd = _build_ai_cmd(model_path, host=host, port=chosen_port, token=token)
    if cmd is None:
        log.error("AI: ML-бэкенд не установлен — установите pentool-ml: pip install pentool-ml")
        return None
    return LocalModelBackend(host=host, port=chosen_port, token=token, cmd=cmd)


def _find_default_model() -> str | None:
    """Find a GGUF model under ~/.pentool/ai/models/."""
    if not AI_MODELS_DIR.exists():
        return None
    for f in AI_MODELS_DIR.iterdir():
        if f.suffix in (".gguf", ".bin"):
            return str(f)
    return None


# The active AI backend for this process, kept here (not inside the TUI) so
# both the TUI and the CLI share one reference for start/stop/health.
_ACTIVE_BACKEND: "LocalModelBackend | None" = None


def is_ai_running() -> bool:
    """True if an ML backend was created and its sidecar is alive."""
    b = _ACTIVE_BACKEND
    if b is None:
        return False
    try:
        from pentool.services.ai.provider import is_model_running

        return is_model_running()
    except Exception:  # noqa: BLE001
        return False


async def start_ai(config: Config, _force: bool = False) -> bool:
    """Bring up the ML sidecar if a model exists and AI is enabled. Lazily idempotent."""
    global _ACTIVE_BACKEND
    if _ACTIVE_BACKEND is not None:
        return True
    if not config.ai_enabled and not _force:
        return False
    backend = get_ai(config, _force=_force)
    if backend is None:
        log.warning("AI: start_ai — модель не найдена или ML-бэкенд не установлен")
        return False
    try:
        ok = await backend.start()
    except Exception as exc:  # noqa: BLE001
        log.error("AI: start_ai failed: %s", exc)
        return False
    if ok:
        _ACTIVE_BACKEND = backend
        log.info("AI: ML-бэкенд запущен")
    return ok


async def stop_ai() -> None:
    """Stop the ML sidecar if it is running."""
    global _ACTIVE_BACKEND
    b = _ACTIVE_BACKEND
    _ACTIVE_BACKEND = None
    if b is not None:
        try:
            await b.close()
        except Exception as exc:  # noqa: BLE001
            log.warning("AI: stop_ai close error: %s", exc)
    try:
        from pentool.services.ai.audit_log import close as audit_close

        audit_close()
    except Exception:
        pass


def get_active_backend() -> "LocalModelBackend | None":
    """Return the active (running) AI backend, if one is up."""
    return _ACTIVE_BACKEND


async def ensure_backend(
    config: Config | None = None,
    _force: bool = False,
) -> "LocalModelBackend | None":
    """Return the running backend, starting it lazily if needed."""
    global _ACTIVE_BACKEND
    if _ACTIVE_BACKEND is not None:
        from pentool.services.ai.provider import is_model_running

        if is_model_running():
            return _ACTIVE_BACKEND
        log.warning("AI: ML-бэкенд остановлен — перезапуск")
        _ACTIVE_BACKEND = None

    if config is None:
        from pentool.core.config import get_config

        config = get_config()

    ok = await start_ai(config, _force=_force)
    return _ACTIVE_BACKEND if ok else None


def _build_ai_cmd(
    model_path: str,
    *,
    host: str = "127.0.0.1",
    port: int = 0,
    token: str | None = None,
) -> list[str] | None:
    """Build the ML sidecar launch command.

    Prefers `pentool-ml`, falls back to the legacy `pentool-mcp-server` binary
    for one release (with a warning), and returns None when neither is
    installed (caller prints `pip install pentool-ml`).
    """
    exe = shutil.which("pentool-ml")
    if exe:
        cmd = [exe, "serve", "--model", model_path, "--host", host, "--port", str(port)]
        if token:
            cmd.extend(["--token", token])
        return cmd
    legacy = shutil.which("pentool-mcp-server")
    if legacy:
        log.warning("AI: legacy pentool-mcp-server found; install pentool-ml (pip install pentool-ml)")
        return [legacy, "--model", model_path]
    return None


# ── AI component setup / re-setup ───────────────────────────────────────────


def ai_setup_required() -> bool:
    """Check whether a first-time AI install is required."""
    return not AI_MODELS_DIR.exists() or not list(AI_MODELS_DIR.iterdir())


def get_model_size_mb() -> int:
    """Return the approximate GGUF file size in MB shown to the user."""
    return 363


def get_ai_system_requirements() -> dict[str, str]:
    """Return the AI model's system requirements for the onboarding message."""
    return {
        "parameters": "350M",
        "context_len": "131072",
        "ram": "< 1 GB",
        "accelerator": "CPU only (no GPU required)",
        "quant": "GGUF-Q8_0",
        "prompt_format": "ChatML",
    }


async def install_ai_components(config: Config, progress_cb: Any = None) -> bool:
    """Download the model and update the config; never installs packages at runtime."""
    AI_MODELS_DIR.mkdir(parents=True, exist_ok=True)

    model_path = AI_MODELS_DIR / "lfm-2.5-350m-heretic.gguf"
    if not model_path.exists():
        if not await _download_gguf(model_path, progress_cb=progress_cb):
            return False

    if shutil.which("pentool-ml") is None:
        if progress_cb:
            progress_cb("ML-бэкенд не установлен — установите pentool-ml: pip install pentool-ml")
        log.warning("AI: pentool-ml is not installed; run: pip install pentool-ml")
        return False
    if progress_cb:
        progress_cb("ML-бэкенд уже установлен")

    config.ai_enabled = True
    config.ai_model_path = str(model_path)
    return True


def _get_model_download_url() -> str:
    """Return the URL for downloading the ready-made GGUF model file."""
    return "https://huggingface.co/FadedRedStar/LFM2.5-350M-heretic-GGUF/resolve/main/LFM2.5-350M-heretic-Q8_0.gguf"


async def _download_gguf(dest: Path, progress_cb: Any = None) -> bool:
    """Download the ready-made GGUF model file to dest and verify the result."""
    import urllib.request

    url = _get_model_download_url()
    if progress_cb:
        progress_cb(f"Downloading LFM2.5-350M-heretic GGUF (~{get_model_size_mb()} MB)...")

    tmp = dest.with_suffix(".gguf.part")
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=120) as resp, open(tmp, "wb") as f:
            total = int(resp.headers.get("Content-Length") or 0)
            downloaded = 0
            while True:
                chunk = resp.read(1 << 20)
                if not chunk:
                    break
                f.write(chunk)
                downloaded += len(chunk)
                if progress_cb and total:
                    pct = downloaded * 100 // total
                    progress_cb(f"Downloading model... {pct}%")
        if not tmp.exists() or tmp.stat().st_size < 100_000_000:
            log.error("AI: скачанный GGUF слишком мал или равен 0: %s", tmp.stat().st_size if tmp.exists() else -1)
            tmp.unlink(missing_ok=True)
            return False
        tmp.replace(dest)
        return True
    except Exception:  # noqa: BLE001
        log.error("AI: не удалось скачать модель %s", url, exc_info=True)
        tmp.unlink(missing_ok=True)
        return False
