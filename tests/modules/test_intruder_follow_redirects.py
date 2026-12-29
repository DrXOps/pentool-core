"""FX-CORE-7: Intruder must honor IntruderConfig.follow_redirects.

Both HTTPClient construction sites in modules/intruder.py (run()'s shared
client and _send_request()'s standalone fallback client) used to ignore
``follow_redirects`` and always follow 3xx responses.
"""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock

import pytest

from pentool.modules.intruder import AttackType, IntruderAttack, IntruderConfig
from pentool.utils.http_client import HTTPClient


def _fake_response(status, headers=None, body=b"", url=""):
    resp = MagicMock()
    resp.status = status
    resp.reason = "OK" if status == 200 else "Found"
    resp.charset = "utf-8"
    resp.headers = headers or {}
    resp.read = AsyncMock(return_value=body)
    resp.url = url
    resp.history = []
    return resp


class _RedirectingSession:
    """Fake aiohttp session enforcing the allow_redirects contract itself."""

    def __init__(self, location="http://example.com/next"):
        self.location = location
        self.requests: list[tuple[str, str, bool]] = []
        self.closed = False

    def _cm(self, resp):
        cm = MagicMock()
        cm.__aenter__ = AsyncMock(return_value=resp)
        cm.__aexit__ = AsyncMock(return_value=False)
        return cm

    def request(self, method, url, **kwargs):
        allow = kwargs.get("allow_redirects", True)
        self.requests.append((method, url, allow))
        if len(self.requests) == 1:
            if allow:
                # Emulate aiohttp: follow the 302 to Location internally.
                self.requests.append((method, self.location, allow))
                return self._cm(_fake_response(200, body=b"final", url=self.location))
            return self._cm(_fake_response(302, headers={"Location": self.location}, body=b"", url=url))
        return self._cm(_fake_response(200, body=b"final", url=url))

    async def close(self):
        self.closed = True


def _config(follow_redirects: bool) -> IntruderConfig:
    return IntruderConfig(
        template="GET / HTTP/1.1\r\nHost: example.com\r\nX-P: §x§\r\n\r\n",
        attack_type=AttackType.SNIPER,
        payload_sets=[["x"]],
        threads=1,
        follow_redirects=follow_redirects,
        timeout=5,
    )


def _install_session(monkeypatch) -> _RedirectingSession:
    session = _RedirectingSession()

    async def _get_session(_self):
        return session

    monkeypatch.setattr(HTTPClient, "_get_session", _get_session)
    return session


def _next_requests(session: _RedirectingSession) -> list[tuple[str, str, bool]]:
    return [r for r in session.requests if "/next" in r[1]]


@pytest.mark.asyncio
class TestIntruderFollowRedirects:
    async def test_run_follow_redirects_false_returns_302_without_following(self, monkeypatch):
        session = _install_session(monkeypatch)
        attack = IntruderAttack(_config(follow_redirects=False))
        results = []
        await attack.run(on_result=results.append, on_progress=lambda done, total: None)

        assert len(results) == 1
        assert results[0].response_status == 302
        assert len(_next_requests(session)) == 0
        assert len(session.requests) == 1

    async def test_run_follow_redirects_true_still_follows(self, monkeypatch):
        session = _install_session(monkeypatch)
        attack = IntruderAttack(_config(follow_redirects=True))
        results = []
        await attack.run(on_result=results.append, on_progress=lambda done, total: None)

        assert len(results) == 1
        assert results[0].response_status == 200
        assert len(_next_requests(session)) == 1

    async def test_send_request_fallback_follow_redirects_false(self, monkeypatch):
        session = _install_session(monkeypatch)
        attack = IntruderAttack(_config(follow_redirects=False))
        result = await attack._send_request(
            1,
            ["x"],
            "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
            client=None,
        )

        assert result.response_status == 302
        assert len(_next_requests(session)) == 0
        assert len(session.requests) == 1

    async def test_send_request_fallback_follow_redirects_true(self, monkeypatch):
        session = _install_session(monkeypatch)
        attack = IntruderAttack(_config(follow_redirects=True))
        result = await attack._send_request(
            1,
            ["x"],
            "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
            client=None,
        )

        assert result.response_status == 200
        assert len(_next_requests(session)) == 1
