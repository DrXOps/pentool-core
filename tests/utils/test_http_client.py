"""Unit tests: utils/http_client.py — the aiohttp-based HTTP client."""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock

import pytest

from pentool.utils.http_client import HTTPClient
from pentool.utils.parser import ParsedRequest


def _fake_resp(status=200, body=b"ok", headers=None, reason="OK", charset="utf-8"):
    resp = MagicMock()
    resp.status = status
    resp.reason = reason
    resp.charset = charset
    resp.headers = headers or {"content-type": "text/html"}
    resp.read = AsyncMock(return_value=body)
    return resp


def _fake_session(resp):
    """Session whose request() returns an async-CM wrapping `resp`."""
    session = MagicMock()
    cm = MagicMock()
    cm.__aenter__ = AsyncMock(return_value=resp)
    cm.__aexit__ = AsyncMock(return_value=False)
    session.request = MagicMock(return_value=cm)
    session.closed = False
    session.close = AsyncMock()
    return session


@pytest.mark.asyncio
async def test_send_basic_and_response():
    session = _fake_session(_fake_resp(body=b"hello"))
    client = HTTPClient()
    client._session = session
    req = ParsedRequest(method="GET", url="http://example.com/", headers={"Host": "example.com"})
    parsed = await client.send(req)
    assert parsed.status == 200
    assert parsed.body == "hello"
    assert parsed._raw_body == b"hello"


@pytest.mark.asyncio
async def test_send_records_final_url_after_redirects():
    resp = _fake_resp(body=b"login")
    resp.url = "http://example.com/login.php"
    session = _fake_session(resp)
    client = HTTPClient()
    client._session = session
    parsed = await client.send(ParsedRequest(method="GET", url="http://example.com/vulnerabilities/ai/", headers={}))
    assert parsed.url == "http://example.com/login.php"


@pytest.mark.asyncio
async def test_send_preserves_all_set_cookie_headers():
    from multidict import CIMultiDict

    cookies = CIMultiDict(
        [
            ("Set-Cookie", "security=impossible; path=/; HttpOnly"),
            ("Set-Cookie", "PHPSESSID=first; path=/"),
            ("Set-Cookie", "PHPSESSID=latest; path=/"),
        ]
    )
    session = _fake_session(_fake_resp(headers=cookies))
    client = HTTPClient()
    client._session = session
    parsed = await client.send(ParsedRequest(method="GET", url="http://x/login.php", headers={}))
    assert parsed.set_cookies == [
        "security=impossible; path=/; HttpOnly",
        "PHPSESSID=first; path=/",
        "PHPSESSID=latest; path=/",
    ]
    assert parsed.headers["Set-Cookie"] == "security=impossible; path=/; HttpOnly"


@pytest.mark.asyncio
async def test_send_preserves_set_cookie_list_from_plain_headers():
    class _Headers(dict):
        pass

    session = _fake_session(_fake_resp(headers=_Headers({"set-cookie": ["a=1; path=/", "PHPSESSID=abc; path=/"]})))
    client = HTTPClient()
    client._session = session
    parsed = await client.send(ParsedRequest(method="GET", url="http://x/login.php", headers={}))
    assert parsed.set_cookies == ["a=1; path=/", "PHPSESSID=abc; path=/"]


@pytest.mark.asyncio
async def test_send_strips_hop_by_hop_headers():
    session = _fake_session(_fake_resp())
    client = HTTPClient()
    client._session = session
    req = ParsedRequest(
        method="GET",
        url="http://x/",
        headers={
            "Host": "x",
            "Connection": "close",
            "Transfer-Encoding": "chunked",
            "Keep-Alive": "timeout=5",
            "Accept": "text/html",
        },
    )
    await client.send(req)
    kwargs = session.request.call_args.kwargs
    send_headers = kwargs["headers"]
    assert "Host" not in send_headers
    assert "Connection" not in send_headers
    assert "Transfer-Encoding" not in send_headers
    assert "Keep-Alive" not in send_headers
    assert send_headers.get("Accept") == "text/html"


@pytest.mark.asyncio
async def test_send_strips_brotli_from_accept_encoding():
    session = _fake_session(_fake_resp())
    client = HTTPClient()
    client._session = session
    req = ParsedRequest(
        method="GET",
        url="http://x/",
        headers={"Accept-Encoding": "gzip, br, zstd, deflate"},
    )
    await client.send(req)
    send_headers = session.request.call_args.kwargs["headers"]
    ae = send_headers["Accept-Encoding"]
    assert "br" not in ae
    assert "zstd" not in ae
    assert "gzip" in ae
    assert "deflate" in ae


@pytest.mark.asyncio
async def test_send_accept_encoding_empty_becomes_default():
    session = _fake_session(_fake_resp())
    client = HTTPClient()
    client._session = session
    req = ParsedRequest(method="GET", url="http://x/", headers={"Accept-Encoding": "br"})
    await client.send(req)
    assert session.request.call_args.kwargs["headers"]["Accept-Encoding"] == "gzip, deflate"


@pytest.mark.asyncio
async def test_send_extra_headers_injected():
    session = _fake_session(_fake_resp())
    client = HTTPClient(extra_headers={"X-Scan": "marker"})
    client._session = session
    req = ParsedRequest(method="GET", url="http://x/", headers={"Accept": "*/*"})
    await client.send(req)
    assert session.request.call_args.kwargs["headers"]["X-Scan"] == "marker"


@pytest.mark.asyncio
async def test_send_skip_extra_headers_omits_auth_headers():
    session = _fake_session(_fake_resp())
    client = HTTPClient(extra_headers={"Cookie": "PHPSESSID=session"})
    client._session = session
    req = ParsedRequest(method="GET", url="http://x/", headers={"Accept": "*/*"}, skip_extra_headers=True)
    await client.send(req)
    send_headers = session.request.call_args.kwargs["headers"]
    assert "Cookie" not in send_headers
    assert send_headers["Accept"] == "*/*"


@pytest.mark.asyncio
async def test_send_skip_extra_headers_does_not_attach_jar_cookie():
    session = _fake_session(_fake_resp())
    client = HTTPClient()
    client._session = session
    client._cookie_jar.update_from_response("http://x/", ["sid=jar-session; path=/"])
    req = ParsedRequest(method="GET", url="http://x/probe", headers={}, skip_extra_headers=True)
    await client.send(req)
    send_headers = session.request.call_args.kwargs["headers"]
    assert "Cookie" not in send_headers


@pytest.mark.asyncio
async def test_jar_cookie_is_attached_and_explicit_wins():
    session = _fake_session(_fake_resp())
    client = HTTPClient()
    client._session = session
    client._cookie_jar.update_from_response("http://x/", ["a=jar; path=/", "b=2; path=/"])
    await client.send(ParsedRequest(method="GET", url="http://x/", headers={"Cookie": "a=explicit"}))
    assert session.request.call_args.kwargs["headers"]["Cookie"] == "a=explicit; b=2"


@pytest.mark.asyncio
async def test_intermediate_redirect_set_cookie_is_preserved_and_jarred():
    from multidict import CIMultiDict

    hop = MagicMock()
    hop.url = "http://x/start"
    hop.headers = CIMultiDict([("Set-Cookie", "a=1; path=/")])
    final = _fake_resp(headers=CIMultiDict([("Set-Cookie", "b=2; path=/")]), body=b"done")
    final.url = "http://x/final"
    final.history = [hop]
    session = _fake_session(final)
    client = HTTPClient()
    client._session = session
    parsed = await client.send(ParsedRequest(method="GET", url="http://x/start", headers={}))
    assert parsed.set_cookies == ["a=1; path=/", "b=2; path=/"]
    assert client._cookie_jar.cookies_for("http://x/final") == {"a": "1", "b": "2"}


@pytest.mark.asyncio
async def test_reset_cookies_drops_jar():
    client = HTTPClient()
    client._cookie_jar.update_from_response("http://x/", ["sid=1; path=/"])
    assert client.has_cookies("http://x/") is True
    client.reset_cookies()
    assert client.has_cookies("http://x/") is False
    assert client._cookie_jar.cookies_for("http://x/") == {}


def test_cookie_jar_invalid_port_does_not_raise():
    from pentool.utils.http_client import CookieJar

    jar = CookieJar()
    jar.update_from_response("http://target.test:notaport/login", ["sid=1; path=/"])
    assert jar.cookies_for("http://target.test:80/app") == {"sid": "1"}


class _MultiRespSession:
    """Fake aiohttp session returning canned responses per request."""

    def __init__(self, responses):
        self._responses = list(responses)
        self.requests: list[tuple[str, str, dict]] = []
        self.closed = False

    def request(self, method, url, **kwargs):
        self.requests.append((method, url, dict(kwargs)))
        resp = self._responses[min(len(self.requests) - 1, len(self._responses) - 1)]
        cm = MagicMock()
        cm.__aenter__ = AsyncMock(return_value=resp)
        cm.__aexit__ = AsyncMock(return_value=False)
        return cm

    async def close(self):
        self.closed = True


def _resp_with(status, headers=None, body=b"", url=""):
    resp = _fake_resp(status=status, headers=headers, body=body)
    resp.url = url
    resp.history = []
    return resp


@pytest.mark.asyncio
async def test_scope_checker_blocks_out_of_scope_redirect_hop():
    """FX-XREPO-1: a 302 Location outside scope is never requested."""
    from pentool.utils.http_client import ScopeDeniedError

    session = _MultiRespSession(
        [
            _resp_with(302, headers={"Location": "http://evil.test/pwn"}, url="http://good.test/start"),
            _resp_with(200, body=b"pwned", url="http://evil.test/pwn"),
        ]
    )
    checked: list[str] = []

    def checker(url: str) -> bool:
        checked.append(url)
        return "evil.test" not in url

    client = HTTPClient(follow_redirects=True, scope_checker=checker)
    client._session = session

    with pytest.raises(ScopeDeniedError):
        await client.send(ParsedRequest(method="GET", url="http://good.test/start", headers={}))

    assert [url for _, url, _ in session.requests] == ["http://good.test/start"]
    assert all("evil.test" not in url for _, url, _ in session.requests)
    assert any("evil.test" in url for url in checked)


@pytest.mark.asyncio
async def test_scope_checker_allows_in_scope_redirect_hop():
    """FX-XREPO-1: an in-scope redirect is followed hop by hop when enabled."""
    session = _MultiRespSession(
        [
            _resp_with(302, headers={"Location": "http://good.test/next"}, url="http://good.test/start"),
            _resp_with(200, body=b"done", url="http://good.test/next"),
        ]
    )
    seen: list[str] = []

    def checker(url: str) -> bool:
        seen.append(url)
        return url.startswith("http://good.test/")

    client = HTTPClient(follow_redirects=True, scope_checker=checker)
    client._session = session

    parsed = await client.send(ParsedRequest(method="GET", url="http://good.test/start", headers={}))

    assert parsed.status == 200
    assert parsed.body == "done"
    assert parsed.url == "http://good.test/next"
    assert [url for _, url, _ in session.requests] == ["http://good.test/start", "http://good.test/next"]
    assert "http://good.test/next" in seen


@pytest.mark.asyncio
async def test_follow_redirects_false_with_scope_checker_returns_302():
    """FX-CORE-8: follow_redirects=False disables redirects regardless of scope."""
    session = _MultiRespSession(
        [_resp_with(302, headers={"Location": "http://good.test/next"}, url="http://good.test/start")]
    )
    client = HTTPClient(follow_redirects=False, scope_checker=lambda url: True)
    client._session = session

    parsed = await client.send(ParsedRequest(method="GET", url="http://good.test/start", headers={}))

    assert parsed.status == 302
    assert len(session.requests) == 1
    assert session.requests[0][2].get("allow_redirects") is False


@pytest.mark.asyncio
async def test_scope_checker_blocks_request_when_redirects_disabled():
    """FX-FIX: follow_redirects=False must still enforce the scope checker fail-closed."""
    from pentool.utils.http_client import ScopeDeniedError

    session = _MultiRespSession([_resp_with(200, body=b"ok", url="http://evil.test/")])
    client = HTTPClient(follow_redirects=False, scope_checker=lambda url: False)
    client._session = session

    with pytest.raises(ScopeDeniedError):
        await client.send(ParsedRequest(method="GET", url="http://evil.test/", headers={}))

    assert session.requests == []


@pytest.mark.asyncio
async def test_scope_redirect_does_not_leak_jar_cookie_to_other_origin():
    session = _MultiRespSession(
        [
            _resp_with(302, headers={"Location": "http://other.test/next"}, url="http://good.test/start"),
            _resp_with(200, body=b"ok", url="http://other.test/next"),
        ]
    )
    client = HTTPClient(follow_redirects=True, scope_checker=lambda url: True)
    client._session = session
    client._cookie_jar.update_from_response("http://good.test/", ["sid=good; path=/"])

    await client.send(ParsedRequest(method="GET", url="http://good.test/start", headers={}))

    assert session.requests[0][2]["headers"]["Cookie"] == "sid=good"
    assert "Cookie" not in session.requests[1][2]["headers"]


@pytest.mark.asyncio
async def test_scope_redirect_strips_auth_headers_on_cross_origin():
    session = _MultiRespSession(
        [
            _resp_with(302, headers={"Location": "http://other.test/next"}, url="http://good.test/start"),
            _resp_with(200, body=b"ok", url="http://other.test/next"),
        ]
    )
    client = HTTPClient(follow_redirects=True, scope_checker=lambda url: True)
    client._session = session

    await client.send(
        ParsedRequest(
            method="GET",
            url="http://good.test/start",
            headers={
                "Authorization": "Bearer secret",
                "Proxy-Authorization": "Basic cHJveHk=",
                "X-Keep": "1",
            },
        )
    )

    first = session.requests[0][2]["headers"]
    second = session.requests[1][2]["headers"]
    assert first["Authorization"] == "Bearer secret"
    assert "Authorization" not in second
    assert "Proxy-Authorization" not in second
    assert second.get("X-Keep") == "1"


@pytest.mark.asyncio
async def test_scope_redirect_same_origin_preserves_cookie():
    session = _MultiRespSession(
        [
            _resp_with(302, headers={"Location": "/next"}, url="http://good.test/start"),
            _resp_with(200, body=b"ok", url="http://good.test/next"),
        ]
    )
    client = HTTPClient(follow_redirects=True, scope_checker=lambda url: True)
    client._session = session
    client._cookie_jar.update_from_response("http://good.test/", ["sid=good; path=/"])

    await client.send(ParsedRequest(method="GET", url="http://good.test/start", headers={}))

    assert session.requests[0][2]["headers"]["Cookie"] == "sid=good"
    assert session.requests[1][2]["headers"]["Cookie"] == "sid=good"


@pytest.mark.asyncio
async def test_scope_redirect_uses_refreshed_jar_cookie_on_next_hop():
    session = _MultiRespSession(
        [
            _resp_with(
                302,
                headers={"Location": "/next", "Set-Cookie": "sid=new; path=/"},
                url="http://good.test/start",
            ),
            _resp_with(200, body=b"ok", url="http://good.test/next"),
        ]
    )
    client = HTTPClient(follow_redirects=True, scope_checker=lambda url: True)
    client._session = session
    client._cookie_jar.update_from_response("http://good.test/", ["sid=old; path=/"])

    await client.send(ParsedRequest(method="GET", url="http://good.test/start", headers={}))

    assert session.requests[0][2]["headers"]["Cookie"] == "sid=old"
    assert session.requests[1][2]["headers"]["Cookie"] == "sid=new"


@pytest.mark.asyncio
async def test_scope_redirect_raises_too_many_redirects():
    import aiohttp

    session = _MultiRespSession([_resp_with(302, headers={"Location": "/loop"}, url="http://good.test/start")])
    client = HTTPClient(follow_redirects=True, scope_checker=lambda url: True)
    client._session = session

    with pytest.raises(aiohttp.TooManyRedirects):
        await client.send(ParsedRequest(method="GET", url="http://good.test/start", headers={}))

    assert len(session.requests) <= HTTPClient._MAX_REDIRECTS + 1


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [301, 302, 303])
async def test_scope_redirect_method_change_drops_body_headers(status):
    session = _MultiRespSession(
        [
            _resp_with(status, headers={"Location": "/done"}, url="http://good.test/submit"),
            _resp_with(200, body=b"ok", url="http://good.test/done"),
        ]
    )
    client = HTTPClient(follow_redirects=True, scope_checker=lambda url: True)
    client._session = session

    await client.send(
        ParsedRequest(
            method="POST",
            url="http://good.test/submit",
            headers={"Content-Type": "application/json", "Content-Length": "2"},
            body="{}",
        )
    )

    method, _url, kwargs = session.requests[1]
    assert method == "GET"
    assert kwargs["data"] is None
    assert "Content-Type" not in kwargs["headers"]
    assert "Content-Length" not in kwargs["headers"]


@pytest.mark.asyncio
async def test_scope_redirect_307_preserves_method_body_and_headers():
    session = _MultiRespSession(
        [
            _resp_with(307, headers={"Location": "/done"}, url="http://good.test/submit"),
            _resp_with(200, body=b"ok", url="http://good.test/done"),
        ]
    )
    client = HTTPClient(follow_redirects=True, scope_checker=lambda url: True)
    client._session = session

    await client.send(
        ParsedRequest(
            method="POST",
            url="http://good.test/submit",
            headers={"Content-Type": "application/json"},
            body="{}",
        )
    )

    method, _url, kwargs = session.requests[1]
    assert method == "POST"
    assert kwargs["data"] == b"{}"
    assert kwargs["headers"].get("Content-Type") == "application/json"


@pytest.mark.asyncio
async def test_send_proxy_url():
    session = _fake_session(_fake_resp())
    client = HTTPClient(proxy_url="http://proxy:8080")
    client._session = session
    req = ParsedRequest(method="GET", url="http://x/", headers={})
    await client.send(req)
    assert session.request.call_args.kwargs["proxy"] == "http://proxy:8080"


@pytest.mark.asyncio
async def test_send_calls_on_request_sent_callback():
    session = _fake_session(_fake_resp(body=b"cb"))
    seen = []
    client = HTTPClient(on_request_sent=lambda req, resp: seen.append((req.method, resp.body)))
    client._session = session
    req = ParsedRequest(method="POST", url="http://x/", headers={"Content-Type": "text/plain"}, body="data")
    await client.send(req)
    assert seen == [("POST", "cb")]


@pytest.mark.asyncio
async def test_send_body_data():
    session = _fake_session(_fake_resp())
    client = HTTPClient()
    client._session = session
    req = ParsedRequest(method="POST", url="http://x/", headers={}, body="abc")
    await client.send(req)
    assert session.request.call_args.kwargs["data"] == b"abc"


@pytest.mark.asyncio
async def test_send_no_body():
    session = _fake_session(_fake_resp())
    client = HTTPClient()
    client._session = session
    req = ParsedRequest(method="GET", url="http://x/", headers={}, body=None)
    await client.send(req)
    assert session.request.call_args.kwargs["data"] is None


@pytest.mark.asyncio
async def test_get_convenience():
    session = _fake_session(_fake_resp())
    client = HTTPClient()
    client._session = session
    parsed = await client.get("http://x/", headers={"Accept": "text/html"})
    assert session.request.call_args.args[0] == "GET"
    assert parsed.status == 200


@pytest.mark.asyncio
async def test_post_convenience():
    session = _fake_session(_fake_resp())
    client = HTTPClient()
    client._session = session
    parsed = await client.post("http://x/", body="a=b", headers={"X": "1"})
    assert session.request.call_args.args[0] == "POST"
    assert parsed.status == 200


@pytest.mark.asyncio
async def test_send_raw_parses():
    session = _fake_session(_fake_resp())
    client = HTTPClient()
    client._session = session
    # Real parse then send — no mock needed, uses the real parser.
    parsed = await client.send_raw("GET http://x/ HTTP/1.1\r\nHost: x\r\n\r\n")
    assert parsed.status == 200


@pytest.mark.asyncio
async def test_close_session():
    session = _fake_session(_fake_resp())
    client = HTTPClient()
    client._session = session
    await client.close()
    session.close.assert_awaited_once()


@pytest.mark.asyncio
async def test_get_session_lazily():
    client = HTTPClient()
    assert client._session is None
    session = await client._get_session()
    assert session is not None
    # second call returns same
    assert await client._get_session() is session


@pytest.mark.asyncio
async def test_async_context_manager():
    client = HTTPClient()
    async with client as c:
        assert c is client


class TestGetSharedHttpClient:
    """4.2: factory builds HTTPClient from the current Config."""

    def test_uses_config_values(self):
        from pentool.core.config import Config, get_config, set_config
        from pentool.utils.http_client import get_shared_http_client

        saved = get_config()
        try:
            cfg = Config(
                verify_ssl=True,
                request_timeout=33,
            )
            set_config(cfg)
            client = get_shared_http_client(cfg=cfg)
            assert client._verify_ssl is True
            assert client._timeout.total == 33
            assert client._extra_headers == {}
        finally:
            set_config(saved)

    def test_extra_headers_and_redirect_passed(self):
        from pentool.core.config import Config, get_config, set_config
        from pentool.utils.http_client import get_shared_http_client

        saved = get_config()
        try:
            cfg = Config()
            set_config(cfg)
            client = get_shared_http_client(
                follow_redirects=False,
                extra_headers={"Cookie": "sid=1"},
                cfg=cfg,
            )
            assert client._follow_redirects is False
            assert client._extra_headers == {"Cookie": "sid=1"}
        finally:
            set_config(saved)
