"""Unit tests: services/ai/provider.py — LocalModelBackend HTTP v1 client."""

from __future__ import annotations

import asyncio
import json
from unittest.mock import AsyncMock, MagicMock

import pytest

from pentool.services.ai import audit_log, provider
from pentool.services.ai.provider import LocalModelBackend

_TOKEN = "unit-secret-token-never-log"


class _FakeResponse:
    def __init__(self, status: int, body: object) -> None:
        self.status = status
        self._text = body if isinstance(body, str) else json.dumps(body)

    async def text(self) -> str:
        return self._text

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return False


class _FakeSession:
    def __init__(self, responses: list[tuple[int, object]] | None = None, *, error: Exception | None = None) -> None:
        self.responses = list(responses or [])
        self.error = error
        self.calls: list[dict] = []
        self.session_kwargs: dict = {}

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return False

    def request(self, method: str, url: str, json=None, headers=None):  # noqa: A002
        self.calls.append({"method": method, "url": url, "json": json, "headers": headers})
        if self.error is not None:
            raise self.error
        status, body = self.responses.pop(0)
        return _FakeResponse(status, body)


def _install_session(monkeypatch: pytest.MonkeyPatch, session: _FakeSession) -> _FakeSession:
    def factory(*args, **kwargs):
        session.session_kwargs = kwargs
        return session

    monkeypatch.setattr(provider.aiohttp, "ClientSession", factory)
    return session


class _FakeStdin:
    def __init__(self) -> None:
        self.written: list[bytes] = []
        self.drain_calls = 0

    def write(self, data: bytes) -> None:
        self.written.append(data)

    async def drain(self) -> None:
        self.drain_calls += 1


class _FakeProcess:
    def __init__(self, pid: int = 4242, *, wait_error: Exception | None = None, returncode: int | None = None) -> None:
        self.pid = pid
        self.returncode = returncode
        self.terminated = False
        self.killed = False
        self.wait_calls = 0
        self._wait_error = wait_error

    def terminate(self) -> None:
        self.terminated = True

    def kill(self) -> None:
        self.killed = True

    async def wait(self) -> int:
        self.wait_calls += 1
        if self._wait_error is not None:
            raise self._wait_error
        self.returncode = 0
        return 0


class TestModelHelpers:
    def test_is_model_busy_reflects_pending_counter(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(provider, "_MODEL_PENDING_REQUESTS", 0)
        assert provider.is_model_busy() is False
        monkeypatch.setattr(provider, "_MODEL_PENDING_REQUESTS", 2)
        assert provider.is_model_busy() is True

    def test_is_model_running_false_without_pid(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(provider, "_MODEL_PROCESS_PID", None)
        monkeypatch.setattr(provider, "_MODEL_EXTERNAL_RUNNING", False)
        assert provider.is_model_running() is False

    def test_is_model_running_true_when_process_check_succeeds(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(provider, "_MODEL_PROCESS_PID", 4242)
        monkeypatch.setattr(provider, "_MODEL_EXTERNAL_RUNNING", False)
        kill = MagicMock()
        monkeypatch.setattr(provider.os, "kill", kill)
        assert provider.is_model_running() is True
        kill.assert_called_once_with(4242, 0)

    def test_is_model_running_clears_stale_pid(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(provider, "_MODEL_PROCESS_PID", 4242)
        monkeypatch.setattr(provider, "_MODEL_EXTERNAL_RUNNING", False)
        monkeypatch.setattr(provider.os, "kill", MagicMock(side_effect=OSError("no such process")))
        assert provider.is_model_running() is False
        assert provider._MODEL_PROCESS_PID is None


class TestStart:
    @pytest.mark.asyncio
    async def test_start_without_command_or_port_returns_false(self) -> None:
        backend = LocalModelBackend()
        assert await backend.start() is False
        assert backend._process is None

    @pytest.mark.asyncio
    async def test_start_spawns_subprocess_sets_pid_and_waits_ready(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(provider, "_MODEL_PROCESS_PID", None)
        process = _FakeProcess(pid=4242)
        create = AsyncMock(return_value=process)
        monkeypatch.setattr(asyncio, "create_subprocess_exec", create)
        backend = LocalModelBackend(host="127.0.0.1", port=5555, token=_TOKEN, cmd=["pentool-ml", "serve"])
        monkeypatch.setattr(backend, "_wait_ready", AsyncMock(return_value=True))

        assert await backend.start() is True

        create.assert_awaited_once_with(
            "pentool-ml",
            "serve",
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
        )
        assert backend._process is process
        assert provider._MODEL_PROCESS_PID == 4242
        await backend.close()

    @pytest.mark.asyncio
    async def test_start_failure_returns_false(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(asyncio, "create_subprocess_exec", AsyncMock(side_effect=OSError("spawn denied")))
        backend = LocalModelBackend(cmd=["pentool-ml", "serve"])
        assert await backend.start() is False
        assert backend._process is None

    @pytest.mark.asyncio
    async def test_start_not_ready_stops_process_and_returns_false(self, monkeypatch: pytest.MonkeyPatch) -> None:
        process = _FakeProcess(pid=77)
        monkeypatch.setattr(asyncio, "create_subprocess_exec", AsyncMock(return_value=process))
        backend = LocalModelBackend(cmd=["pentool-ml", "serve"])
        monkeypatch.setattr(backend, "_wait_ready", AsyncMock(return_value=False))
        assert await backend.start() is False
        assert process.terminated is True
        assert backend._process is None

    @pytest.mark.asyncio
    async def test_start_external_port_checks_health(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(provider, "_MODEL_EXTERNAL_RUNNING", False)
        backend = LocalModelBackend(host="127.0.0.1", port=9000, token=_TOKEN)
        monkeypatch.setattr(backend, "health", AsyncMock(return_value=True))
        assert await backend.start() is True
        assert provider._MODEL_EXTERNAL_RUNNING is True
        assert provider.is_model_running() is True
        await backend.close()
        assert provider._MODEL_EXTERNAL_RUNNING is False

    @pytest.mark.asyncio
    async def test_start_external_port_health_false(self, monkeypatch: pytest.MonkeyPatch) -> None:
        backend = LocalModelBackend(port=9000)
        monkeypatch.setattr(backend, "health", AsyncMock(return_value=False))
        assert await backend.start() is False


class TestHttpJson:
    @pytest.mark.asyncio
    async def test_get_and_post_send_bearer_token_and_json(self, monkeypatch: pytest.MonkeyPatch) -> None:
        session = _install_session(monkeypatch, _FakeSession([(200, {"ok": True}), (200, {"ok": True, "result": {}})]))
        backend = LocalModelBackend(host="127.0.0.1", port=8123, token=_TOKEN)

        assert await backend._http_json("GET", "/v1/health") == (200, '{"ok": true}')
        assert await backend._http_json("POST", "/v1/generate", {"task": "t"}) == (200, '{"ok": true, "result": {}}')

        first, second = session.calls
        assert first["method"] == "GET"
        assert first["url"] == "http://127.0.0.1:8123/v1/health"
        assert first["json"] is None
        assert first["headers"]["Authorization"] == f"Bearer {_TOKEN}"
        assert second["method"] == "POST"
        assert second["url"] == "http://127.0.0.1:8123/v1/generate"
        assert second["json"] == {"task": "t"}
        assert second["headers"]["Authorization"] == f"Bearer {_TOKEN}"
        assert "timeout" in session.session_kwargs

    @pytest.mark.asyncio
    async def test_transport_error_returns_none_and_does_not_log_token(
        self, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        _install_session(monkeypatch, _FakeSession(error=OSError("down")))
        backend = LocalModelBackend(port=8123, token=_TOKEN)
        with caplog.at_level("DEBUG", logger="pentool.services.ai.provider"):
            assert await backend._http_json("GET", "/v1/health") is None
        assert _TOKEN not in caplog.text

    @pytest.mark.asyncio
    async def test_no_port_returns_none_without_http(self) -> None:
        backend = LocalModelBackend(port=0)
        assert await backend._http_json("GET", "/v1/health") is None


class TestGenerate:
    @pytest.mark.asyncio
    async def test_unknown_task_returns_none_without_request(self, monkeypatch: pytest.MonkeyPatch) -> None:
        audit = MagicMock()
        monkeypatch.setattr(audit_log, "log", audit)
        backend = LocalModelBackend(port=8123)
        http = AsyncMock()
        monkeypatch.setattr(backend, "_http_json", http)
        assert await backend.generate("definitely_not_a_registered_task") is None
        http.assert_not_awaited()
        audit.assert_not_called()

    @pytest.mark.asyncio
    async def test_generate_posts_prompt_and_parses_dict_result(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(provider, "_MODEL_PENDING_REQUESTS", 0)
        audit = MagicMock()
        monkeypatch.setattr(audit_log, "log", audit)
        backend = LocalModelBackend(port=8123, token=_TOKEN)
        seen: dict[str, object] = {}

        async def fake_http(method: str, path: str, payload: dict | None = None):
            seen.update(method=method, path=path, payload=payload, pending=provider._MODEL_PENDING_REQUESTS)
            return 200, json.dumps({"ok": True, "result": {"items": ["a", "b"]}})

        monkeypatch.setattr(backend, "_http_json", fake_http)
        result = await backend.generate("choose_checks", {"url": "http://example.com"})

        assert result == {"items": ["a", "b"]}
        assert seen["method"] == "POST" and seen["path"] == "/v1/generate"
        payload = seen["payload"]
        assert payload["task"] == "choose_checks"
        assert payload["context"] == {"url": "http://example.com"}
        assert "system_prompt" in payload and "max_tokens" in payload and "temperature" in payload
        assert seen["pending"] == 1
        assert provider._MODEL_PENDING_REQUESTS == 0
        kwargs = audit.call_args.kwargs
        assert kwargs["task"] == "choose_checks"
        assert kwargs["parsed_response"] == {"items": ["a", "b"]}

    @pytest.mark.asyncio
    async def test_generate_list_result_is_wrapped_in_items(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(audit_log, "log", MagicMock())
        backend = LocalModelBackend(port=8123)
        monkeypatch.setattr(
            backend, "_http_json", AsyncMock(return_value=(200, json.dumps({"ok": True, "result": ["one"]})))
        )
        assert await backend.generate("choose_checks") == {"items": ["one"]}

    @pytest.mark.asyncio
    async def test_generate_primitive_result_returns_none(self, monkeypatch: pytest.MonkeyPatch) -> None:
        audit = MagicMock()
        monkeypatch.setattr(audit_log, "log", audit)
        backend = LocalModelBackend(port=8123)
        monkeypatch.setattr(
            backend, "_http_json", AsyncMock(return_value=(200, json.dumps({"ok": True, "result": 42})))
        )
        assert await backend.generate("choose_checks") is None
        assert audit.call_args.kwargs["parsed_response"] is None

    @pytest.mark.asyncio
    async def test_generate_empty_or_error_responses_audit_errors(self, monkeypatch: pytest.MonkeyPatch) -> None:
        audit = MagicMock()
        monkeypatch.setattr(audit_log, "log", audit)
        backend = LocalModelBackend(port=8123)

        monkeypatch.setattr(backend, "_http_json", AsyncMock(return_value=None))
        assert await backend.generate("choose_checks") is None
        assert "Empty response from model server" in audit.call_args.kwargs["error"]
        assert "MCP" not in audit.call_args.kwargs["error"]

        monkeypatch.setattr(backend, "_http_json", AsyncMock(return_value=(500, "server error")))
        assert await backend.generate("choose_checks") is None
        assert audit.call_args.kwargs["error"] == "HTTP 500"

        monkeypatch.setattr(backend, "_http_json", AsyncMock(return_value=(200, json.dumps({"ok": False}))))
        assert await backend.generate("choose_checks") is None
        assert audit.call_args.kwargs["error"]

        monkeypatch.setattr(backend, "_http_json", AsyncMock(return_value=(200, "not-json")))
        assert await backend.generate("choose_checks") is None
        assert audit.call_args.kwargs["raw_response"] == "not-json"
        assert audit.call_args.kwargs["error"]


class TestHealth:
    @pytest.mark.asyncio
    async def test_health_true_when_sidecar_reports_ok(self, monkeypatch: pytest.MonkeyPatch) -> None:
        backend = LocalModelBackend(port=8123)
        monkeypatch.setattr(backend, "_http_json", AsyncMock(return_value=(200, '{"ok": true}')))
        assert await backend.health() is True

    @pytest.mark.asyncio
    async def test_health_false_cases(self, monkeypatch: pytest.MonkeyPatch) -> None:
        backend = LocalModelBackend(port=8123)
        for response in (
            None,
            (200, '{"ok": false}'),
            (500, '{"ok": true}'),
            (200, "not-json"),
            (200, ""),
        ):
            monkeypatch.setattr(backend, "_http_json", AsyncMock(return_value=response))
            assert await backend.health() is False

    @pytest.mark.asyncio
    async def test_health_false_when_request_raises(self, monkeypatch: pytest.MonkeyPatch) -> None:
        backend = LocalModelBackend(port=8123)
        monkeypatch.setattr(backend, "_http_json", AsyncMock(side_effect=RuntimeError("boom")))
        assert await backend.health() is False


class TestClose:
    @pytest.mark.asyncio
    async def test_close_without_process_is_noop(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(provider, "_MODEL_EXTERNAL_RUNNING", True)
        backend = LocalModelBackend()
        await backend.close()
        assert backend._process is None
        assert provider._MODEL_EXTERNAL_RUNNING is False

    @pytest.mark.asyncio
    async def test_close_terminates_process_and_clears_pid(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(provider, "_MODEL_PROCESS_PID", 4242)
        process = _FakeProcess(pid=4242)
        backend = LocalModelBackend(cmd=["x"])
        backend._process = process
        await backend.close()
        assert process.terminated is True and process.wait_calls == 1
        assert provider._MODEL_PROCESS_PID is None
        assert backend._process is None

    @pytest.mark.asyncio
    async def test_close_kills_process_when_wait_times_out(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(provider, "_MODEL_PROCESS_PID", 4242)
        process = _FakeProcess(pid=4242, wait_error=asyncio.TimeoutError())
        backend = LocalModelBackend(cmd=["x"])
        backend._process = process
        await backend.close()
        assert process.killed is True
        assert backend._process is None

    @pytest.mark.asyncio
    async def test_close_keeps_foreign_pid(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(provider, "_MODEL_PROCESS_PID", 9999)
        process = _FakeProcess(pid=4242)
        backend = LocalModelBackend(cmd=["x"])
        backend._process = process
        await backend.close()
        assert provider._MODEL_PROCESS_PID == 9999
