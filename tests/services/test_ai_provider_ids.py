"""LocalModelBackend concurrent HTTP generate tests."""

from __future__ import annotations

import asyncio
import json

import pytest

from pentool.services.ai import audit_log, provider
from pentool.services.ai.provider import LocalModelBackend

_TOKEN = "concurrent-token-never-logged"


class _FakeResponse:
    def __init__(self, body: dict) -> None:
        self.status = 200
        self._text = json.dumps(body)

    async def text(self) -> str:
        return self._text

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return False


class _ConcurrentSession:
    def __init__(self) -> None:
        self.payloads: list[dict] = []
        self.auth_headers: list[str] = []

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return False

    def request(self, method: str, url: str, json=None, headers=None):  # noqa: A002
        assert method == "POST" and url.endswith("/v1/generate")
        self.payloads.append(json)
        self.auth_headers.append(headers["Authorization"])
        n = json["context"]["n"]
        asyncio.get_running_loop().call_later(0, lambda: None)
        return _FakeResponse({"ok": True, "result": {"echo": n}})


def test_concurrent_calls_each_get_their_own_result(monkeypatch: pytest.MonkeyPatch) -> None:
    session = _ConcurrentSession()
    monkeypatch.setattr(provider.aiohttp, "ClientSession", lambda *a, **k: session)
    monkeypatch.setattr(audit_log, "log", lambda **kwargs: None)
    backend = LocalModelBackend(host="127.0.0.1", port=8123, token=_TOKEN)

    async def run():
        r1, r2 = await asyncio.gather(
            backend.generate("choose_checks", {"n": 1}),
            backend.generate("choose_checks", {"n": 2}),
        )
        r3 = await backend.generate("choose_checks", {"n": 3})
        return r1, r2, r3

    r1, r2, r3 = asyncio.run(run())
    assert r1 == {"echo": 1}
    assert r2 == {"echo": 2}
    assert r3 == {"echo": 3}
    assert [p["context"]["n"] for p in session.payloads] == [1, 2, 3]
    assert session.auth_headers == [f"Bearer {_TOKEN}"] * 3
    assert provider._MODEL_PENDING_REQUESTS == 0
