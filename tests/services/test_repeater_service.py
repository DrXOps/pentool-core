"""Unit tests for pentool/services/repeater_service.py."""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock, patch

import pytest


@pytest.fixture
def repeater_api():
    api = MagicMock()
    api.send = AsyncMock()
    return api


@pytest.fixture
def service(repeater_api):
    from pentool.services.repeater_service import RepeaterService

    return RepeaterService(repeater_api=repeater_api)


@pytest.fixture
def service_no_api():
    from pentool.services.repeater_service import RepeaterService

    return RepeaterService(repeater_api=None)


class TestRepeaterServiceSendRequest:
    @pytest.mark.asyncio
    async def test_send_via_api(self, service, repeater_api):
        from pentool.utils.parser import ParsedResponse

        resp = ParsedResponse(status=200, headers={}, body="OK")
        repeater_api.send.return_value = resp

        raw = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
        result, elapsed, error = await service.send_request(raw)
        assert result is resp
        assert error is None
        assert elapsed >= 0

    @pytest.mark.asyncio
    async def test_send_exception_returns_error(self, service, repeater_api):
        repeater_api.send.side_effect = ValueError("bad request")
        raw = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
        result, elapsed, error = await service.send_request(raw)
        assert error is not None

    @pytest.mark.asyncio
    async def test_send_exception(self, service, repeater_api):
        repeater_api.send.side_effect = Exception("Connection refused")
        raw = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
        result, elapsed, error = await service.send_request(raw)
        assert result is None
        assert "Connection refused" in error

    @pytest.mark.asyncio
    async def test_send_without_api_spins_up_own_api(self, service_no_api):
        from pentool.utils.parser import ParsedResponse

        resp = ParsedResponse(status=200, headers={}, body="OK")

        # 4.3: when no RepeaterAPI was injected, the service creates its own
        # (single route through the API layer) rather than a raw HTTPClient.

        with patch("pentool.services.repeater_service.RepeaterAPI") as mock_api_cls:
            mock_api = AsyncMock()
            mock_api.send = AsyncMock(return_value=resp)
            mock_api_cls.return_value = mock_api

            raw = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
            result, elapsed, error = await service_no_api.send_request(raw)
            # sent through the (self-created) API, without history (save=False)
            mock_api.send.assert_awaited_once()
            kwargs = mock_api.send.call_args.kwargs
            assert kwargs.get("save") is False
            assert result is resp

    @pytest.mark.asyncio
    async def test_elapsed_ms_returned(self, service, repeater_api):
        from pentool.utils.parser import ParsedResponse

        resp = ParsedResponse(status=200, headers={}, body="OK")
        repeater_api.send.return_value = resp

        raw = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
        _, elapsed, _ = await service.send_request(raw)
        assert isinstance(elapsed, int)
        assert elapsed >= 0


class TestRepeaterServiceFollowRedirects:
    """FX-CORE-8 / FX-XREPO-1: follow_redirects and per-hop scope checks."""

    @staticmethod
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

        def __init__(self, location, target_url):
            self.location = location
            self.target_url = target_url
            self.requests = []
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
                    # emulate aiohttp: follow the 302 to the Location target
                    target = self.location
                    self.requests.append((method, target, allow))
                    return self._cm(TestRepeaterServiceFollowRedirects._fake_response(200, body=b"final", url=target))
                return self._cm(
                    TestRepeaterServiceFollowRedirects._fake_response(
                        302, headers={"Location": self.location}, body=b"", url=url
                    )
                )
            return self._cm(TestRepeaterServiceFollowRedirects._fake_response(200, body=b"final", url=self.target_url))

        async def close(self):
            self.closed = True

    @pytest.mark.asyncio
    async def test_send_request_forwards_follow_redirects_false_to_api(self, service, repeater_api):
        from pentool.utils.parser import ParsedResponse

        repeater_api.send.return_value = ParsedResponse(status=302, headers={"Location": "http://example.com/next"})
        raw = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
        await service.send_request(raw, follow_redirects=False)
        assert repeater_api.send.await_args.kwargs.get("follow_redirects") is False

    @pytest.mark.asyncio
    async def test_follow_redirects_false_returns_302_without_following(self, monkeypatch):
        from pentool.api.repeater_api import RepeaterAPI
        from pentool.services.repeater_service import RepeaterService
        from pentool.utils.http_client import HTTPClient

        session = self._RedirectingSession("http://example.com/next", "http://example.com/next")

        async def _get_session(_self):
            return session

        monkeypatch.setattr(HTTPClient, "_get_session", _get_session)

        svc = RepeaterService(repeater_api=RepeaterAPI(db_path=""))
        raw = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
        resp, _, error = await svc.send_request(raw, follow_redirects=False)

        assert error is None
        assert resp is not None
        assert resp.status == 302
        assert len(session.requests) == 1
        assert [url for _, url, _ in session.requests] == ["http://example.com/"]

    @pytest.mark.asyncio
    async def test_follow_redirects_true_still_follows(self, monkeypatch):
        from pentool.api.repeater_api import RepeaterAPI
        from pentool.services.repeater_service import RepeaterService
        from pentool.utils.http_client import HTTPClient

        session = self._RedirectingSession("http://example.com/next", "http://example.com/next")

        async def _get_session(_self):
            return session

        monkeypatch.setattr(HTTPClient, "_get_session", _get_session)

        svc = RepeaterService(repeater_api=RepeaterAPI(db_path=""))
        raw = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
        resp, _, error = await svc.send_request(raw, follow_redirects=True)

        assert error is None
        assert resp is not None
        assert resp.status == 200
        assert [url for _, url, _ in session.requests][-1] == "http://example.com/next"

    @pytest.mark.asyncio
    async def test_out_of_scope_redirect_hop_is_blocked(self, monkeypatch):
        from pentool.api.repeater_api import RepeaterAPI
        from pentool.services.repeater_service import RepeaterService
        from pentool.utils.http_client import HTTPClient

        session = self._RedirectingSession("http://evil.test/pwn", "http://evil.test/pwn")

        async def _get_session(_self):
            return session

        monkeypatch.setattr(HTTPClient, "_get_session", _get_session)

        svc = RepeaterService(repeater_api=RepeaterAPI(db_path=""))
        raw = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
        resp, _, error = await svc.send_request(
            raw,
            follow_redirects=True,
            scope_checker=lambda url: "evil.test" not in url,
        )

        assert resp is None
        assert error is not None and "scope_denied" in error
        assert [url for _, url, _ in session.requests] == ["http://example.com/"]
        assert all("evil.test" not in url for _, url, _ in session.requests)


class TestRepeaterServiceClose:
    @pytest.mark.asyncio
    async def test_close_is_idempotent_noop(self, service, service_no_api, repeater_api):
        """4.3: the service no longer owns a standalone HTTP client — close()
        is a safe, idempotent no-op: it returns None, never touches the
        injected API, and never constructs a replacement API when none was
        injected."""
        assert await service.close() is None
        assert await service.close() is None
        repeater_api.send.assert_not_awaited()

        with patch("pentool.services.repeater_service.RepeaterAPI") as mock_api_cls:
            assert await service_no_api.close() is None
            mock_api_cls.assert_not_called()
        assert service_no_api._repeater_api is None
