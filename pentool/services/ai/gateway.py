"""One AI façade for the whole app: state(), classify(), generate().

Design constraints:
* The verdict rule: classify() returns scores/hint labels only and never creates findings.
* Degradation: with no model artefacts classify() returns None and state() reports what runs.
* Local only: no network client is imported here; the generator bridge is the loopback
  sidecar managed by provider.py / factory.py.
"""

from __future__ import annotations

import logging
from typing import Any

log = logging.getLogger(__name__)

__all__ = ["Gateway", "get_gateway", "reset_gateway"]


class Gateway:
    """The single AI façade. Cheap to construct, safe to call when AI is off."""

    def __init__(self, config: Any = None) -> None:
        self._config = config

    def state(self) -> dict[str, Any]:
        """What AI is actually available right now.

        backend: 'ml' | 'none'; tier/classifier for the future classifier;
        generator_on, model and reason for the CLI and logs. Never raises.
        """
        try:
            from pentool.core.config import get_config

            config = self._config if self._config is not None else get_config()
        except Exception as exc:  # noqa: BLE001 — state() must always answer
            return self._state_dict("none", reason=f"config unavailable: {type(exc).__name__}")

        enabled = bool(getattr(config, "ai_enabled", False))
        if not enabled:
            return self._state_dict("none", reason="ai_enabled is off")

        try:
            from pentool.services.ai.provider import is_model_running

            running = bool(is_model_running())
        except Exception:  # noqa: BLE001
            running = False

        model = str(getattr(config, "ai_model_path", "") or "") or None
        if running:
            return self._state_dict("ml", model=model, generator_on=True, reason="local model server is alive")
        return self._state_dict("none", model=model, reason="AI is enabled but the ML backend is not running")

    @staticmethod
    def _state_dict(
        backend: str,
        *,
        model: str | None = None,
        reason: str = "",
        tier: str | None = None,
        classifier: str | None = None,
        generator_on: bool = False,
    ) -> dict[str, Any]:
        return {
            "backend": backend,
            "tier": tier,
            "classifier": classifier,
            "generator_on": generator_on,
            "model": model,
            "reason": reason,
        }

    async def classify(self, request: str, response: str) -> dict[str, Any] | None:
        """Score a (request, response) pair. Returns None when there is no model.

        The returned value is a HINT. Callers may reorder with it, explain with it, or
        ignore it; nothing here decides that a finding exists.
        """
        return None

    async def generate(self, task: str, context: dict[str, Any] | None = None) -> dict[str, Any] | None:
        """Run a registered generative task through whatever backend is up."""
        try:
            from pentool.services.ai.factory import ensure_backend

            backend = await ensure_backend(self._config)
        except Exception as exc:  # noqa: BLE001 — AI is optional everywhere
            log.debug("gateway.generate: no backend (%s)", exc)
            return None
        if backend is None:
            return None
        try:
            return await backend.generate(task, context)
        except Exception as exc:  # noqa: BLE001 — a model failure must not break the caller
            log.warning("gateway.generate: task %s failed: %s", task, type(exc).__name__)
            return None


_GATEWAY: Gateway | None = None


def get_gateway(config: Any = None) -> Gateway:
    """Return the process-wide façade (created lazily)."""
    global _GATEWAY
    if _GATEWAY is None:
        _GATEWAY = Gateway(config)
    return _GATEWAY


def reset_gateway() -> None:
    """Drop the cached façade — tests and a config reload need a fresh state()."""
    global _GATEWAY
    _GATEWAY = None
