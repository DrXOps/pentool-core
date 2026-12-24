"""AI backend providers.

AIBackend — abstract base class.
LocalModelBackend — talks to the local ML sidecar over HTTP (v1 API:
GET /v1/health, POST /v1/generate) with a per-process bearer token.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
from abc import ABC, abstractmethod
from typing import Any

import aiohttp

from pentool.services.ai.prompts import REGISTRY

log = logging.getLogger(__name__)

# Module-level handle to the "currently alive" model sidecar PID, so the
# Dashboard status LED can show RUNNING without owning a backend instance.
_MODEL_PROCESS_PID: int | None = None
_MODEL_EXTERNAL_RUNNING: bool = False

# Counter of active model requests — incremented before generate, decremented
# after. ActivityIndicator.AI watches it: it blinks only while > 0.
_MODEL_PENDING_REQUESTS: int = 0


def is_model_busy() -> bool:
    """True if there are pending AI requests being processed."""
    return _MODEL_PENDING_REQUESTS > 0


def is_model_running() -> bool:
    """True if a model sidecar is currently alive in this process."""
    global _MODEL_PROCESS_PID
    if _MODEL_EXTERNAL_RUNNING:
        return True
    pid = _MODEL_PROCESS_PID
    if not pid:
        return False
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        _MODEL_PROCESS_PID = None  # stale — process died while we weren't looking
        return False


class AIBackend(ABC):
    """Abstract AI backend."""

    @abstractmethod
    async def generate(self, task_name: str, context: dict[str, Any] | None = None) -> dict[str, Any] | None:
        """Call AI for task_name with the given context.

        Returns the parsed JSON response, or None on error/timeout.
        """

    @abstractmethod
    async def health(self) -> bool:
        """Check the backend is alive and responding."""

    @abstractmethod
    async def close(self) -> None:
        """Release resources."""


class LocalModelBackend(AIBackend):
    """HTTP client for a local ML sidecar (`pentool-ml` v1 API)."""

    def __init__(
        self,
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        token: str | None = None,
        cmd: list[str] | None = None,
        timeout: float = 120.0,
    ) -> None:
        self._host = host or "127.0.0.1"
        self._port = int(port or 0)
        self._token = token
        self._cmd = list(cmd) if cmd else None
        self._timeout = float(timeout)
        self._process: asyncio.subprocess.Process | None = None

    @property
    def port(self) -> int:
        return self._port

    @property
    def command(self) -> list[str] | None:
        return self._cmd

    async def start(self) -> bool:
        """Start the configured model sidecar, or verify an external one."""
        if self._process is not None and self._process.returncode is None:
            return True
        if self._cmd is None:
            if self._port <= 0:
                log.error("LocalModelBackend: no command and no port configured")
                return False
            ok = await self.health()
            if ok:
                global _MODEL_EXTERNAL_RUNNING
                _MODEL_EXTERNAL_RUNNING = True
                log.info("ML model backend connected (port=%s)", self._port)
            return ok
        try:
            self._process = await asyncio.create_subprocess_exec(
                *self._cmd,
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL,
            )
            global _MODEL_PROCESS_PID
            _MODEL_PROCESS_PID = self._process.pid
            log.info("ML model backend started (PID=%s, port=%s)", self._process.pid, self._port)
            if await self._wait_ready():
                return True
            log.error("LocalModelBackend: model server did not become healthy; stopping")
            await self.close()
            return False
        except Exception as exc:
            log.error("LocalModelBackend: failed to start model server: %s", exc)
            self._process = None
            return False

    async def _wait_ready(self, timeout: float = 10.0) -> bool:
        """Poll /v1/health until the sidecar is ready or the process exits."""
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout
        while loop.time() < deadline:
            if self._process is not None and self._process.returncode is not None:
                return False
            if await self.health():
                return True
            await asyncio.sleep(0.1)
        return False

    async def _http_json(self, method: str, path: str, payload: dict[str, Any] | None = None) -> tuple[int, str] | None:
        """Perform one HTTP request to the sidecar; None on transport errors."""
        if self._port <= 0:
            return None
        url = f"http://{self._host}:{self._port}{path}"
        headers = {"Accept": "application/json"}
        if self._token:
            headers["Authorization"] = f"Bearer {self._token}"
        try:
            timeout = aiohttp.ClientTimeout(total=self._timeout)
            async with aiohttp.ClientSession(timeout=timeout) as session:
                async with session.request(method, url, json=payload, headers=headers) as resp:
                    text = await resp.text()
                    return int(resp.status), text
        except Exception as exc:
            log.debug("LocalModelBackend: %s %s failed: %s", method, path, type(exc).__name__)
            return None

    async def generate(self, task_name: str, context: dict[str, Any] | None = None) -> dict[str, Any] | None:
        """POST the task to /v1/generate and parse the JSON result."""
        from pentool.services.ai.audit_log import log as audit_log

        global _MODEL_PENDING_REQUESTS

        task = REGISTRY.get(task_name)
        if not task:
            log.warning("LocalModelBackend: unknown task %s", task_name)
            return None

        prompt_data: dict[str, Any] = {
            "task": task_name,
            "system_prompt": task.system_prompt,
            "max_tokens": task.max_tokens,
            "temperature": task.temperature,
        }
        if context:
            prompt_data["context"] = context

        _MODEL_PENDING_REQUESTS += 1
        try:
            response = await self._http_json("POST", "/v1/generate", prompt_data)
        finally:
            _MODEL_PENDING_REQUESTS -= 1

        if response is None:
            audit_log(task=task_name, prompt_data=prompt_data, error="Empty response from model server")
            return None
        status, text = response
        if status != 200:
            log.warning("LocalModelBackend: generate %s returned HTTP %s", task_name, status)
            audit_log(task=task_name, prompt_data=prompt_data, raw_response=text, error=f"HTTP {status}")
            return None
        try:
            data = json.loads(text) if text.strip() else {}
            if not isinstance(data, dict) or not data.get("ok"):
                raise ValueError("model server returned ok=false")
            parsed = data.get("result")
            result = parsed if isinstance(parsed, dict) else {"items": parsed} if isinstance(parsed, list) else None
            audit_log(
                task=task_name,
                prompt_data=prompt_data,
                raw_response=text,
                parsed_response=result,
            )
            return result
        except Exception as exc:
            log.error("LocalModelBackend: failed to parse response: %s", exc)
            audit_log(
                task=task_name,
                prompt_data=prompt_data,
                raw_response=text,
                error=str(exc),
            )
            return None

    async def health(self) -> bool:
        """GET /v1/health and return whether the sidecar reports ok."""
        try:
            response = await self._http_json("GET", "/v1/health")
        except Exception:
            return False
        if response is None:
            return False
        status, text = response
        if status != 200:
            return False
        try:
            data = json.loads(text) if text.strip() else {}
            return isinstance(data, dict) and bool(data.get("ok", False))
        except Exception:
            return False

    async def close(self) -> None:
        """Stop the model sidecar subprocess (or detach an external sidecar)."""
        global _MODEL_PROCESS_PID, _MODEL_EXTERNAL_RUNNING
        _MODEL_EXTERNAL_RUNNING = False
        process = self._process
        self._process = None
        if process is None:
            return
        try:
            process.terminate()
            await asyncio.wait_for(process.wait(), timeout=5.0)
        except asyncio.TimeoutError:
            process.kill()
        except Exception as exc:
            log.debug("LocalModelBackend: close error: %s", exc)
        log.info("ML model backend stopped (PID=%s)", process.pid)
        if _MODEL_PROCESS_PID == process.pid:
            _MODEL_PROCESS_PID = None
