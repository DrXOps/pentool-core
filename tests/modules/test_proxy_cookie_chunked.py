"""Unit tests: proxy Set-Cookie serialization (FX-CORE-3) and chunked/oversized
request-body reading (FX-CORE-4).

Covers:
- ``_read_http_message`` decodes ``Transfer-Encoding: chunked`` bodies and leaves
  the reader empty for the next request.
- ``_read_http_message`` truncates bodies larger than ``_MAX_BODY`` and drains
  the remainder so the next keep-alive request starts clean.
- ``_response_to_bytes`` / ``_response_to_raw`` emit one ``Set-Cookie`` line per
  ``ParsedResponse.set_cookies`` entry (never collapsed into a single header).
- ``InterceptedRequest.to_dict`` / ``from_dict`` round-trip ``set_cookies`` and
  ``_raw_body`` (including through JSON, as the daemon IPC does).
"""

from __future__ import annotations

import asyncio
import json
from datetime import datetime, timezone

import pytest

from pentool.modules import proxy as proxy_module
from pentool.modules.proxy import InterceptedRequest, ProxyServer
from pentool.utils.parser import ParsedResponse


def _reader(data: bytes = b"") -> asyncio.StreamReader:
    reader = asyncio.StreamReader()
    if data:
        reader.feed_data(data)
    reader.feed_eof()
    return reader


def _server() -> ProxyServer:
    return ProxyServer(host="127.0.0.1", port=19081, cert_dir="unused-certs-dir")


def _set_cookie_lines(raw: str) -> list[str]:
    return [line for line in raw.split("\r\n") if line.lower().startswith("set-cookie:")]


class TestReadHttpMessageChunked:
    @pytest.mark.asyncio
    async def test_chunked_body_is_decoded_and_reader_left_empty(self) -> None:
        raw = (
            b"POST /u HTTP/1.1\r\nHost: ex\r\n"
            b"Transfer-Encoding: chunked\r\n\r\n"
            b"5\r\nhello\r\n0\r\n\r\n"
        )
        reader = _reader(raw)
        message = await _server()._read_http_message(reader)
        assert message.endswith("\r\n\r\nhello")
        assert "hello" in message
        assert "5\r\nhello" not in message
        assert await asyncio.wait_for(reader.read(1024), timeout=0.5) == b""
        assert reader.at_eof()

    @pytest.mark.asyncio
    async def test_chunked_multiple_chunks_and_next_request_preserved(self) -> None:
        raw = (
            b"POST /u HTTP/1.1\r\nHost: ex\r\n"
            b"Transfer-Encoding: chunked\r\n\r\n"
            b"3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n"
            b"GET /next HTTP/1.1\r\nHost: ex\r\n\r\n"
        )
        reader = _reader(raw)
        message = await _server()._read_http_message(reader)
        assert message.endswith("\r\n\r\nabcde")
        remaining = await asyncio.wait_for(reader.read(1024), timeout=0.5)
        assert remaining == b"GET /next HTTP/1.1\r\nHost: ex\r\n\r\n"

    @pytest.mark.asyncio
    async def test_chunked_body_is_truncated_at_max_body_without_garbage(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(proxy_module, "_MAX_BODY", 4)
        next_req = b"GET /next HTTP/1.1\r\nHost: ex\r\n\r\n"
        raw = (
            b"POST /u HTTP/1.1\r\nHost: ex\r\n"
            b"Transfer-Encoding: chunked\r\n\r\n"
            b"6\r\nabcdef\r\n3\r\nghi\r\n0\r\n\r\n"
        ) + next_req
        reader = _reader(raw)
        message = await _server()._read_http_message(reader)
        assert message.endswith("\r\n\r\nabcd")
        assert "ef" not in message.split("\r\n\r\n", 1)[1]
        assert await asyncio.wait_for(reader.read(1024), timeout=0.5) == next_req


class TestReadHttpMessageChunkedStrict:
    @pytest.mark.asyncio
    async def test_chunked_decoded_body_replaces_transfer_encoding_with_content_length(self) -> None:
        raw = (
            b"POST /u HTTP/1.1\r\nHost: ex\r\n"
            b"Transfer-Encoding: chunked\r\n\r\n"
            b"5\r\nhello\r\n0\r\n\r\n"
        )
        message = await _server()._read_http_message(_reader(raw))
        head, _, body = message.partition("\r\n\r\n")
        assert body == "hello"
        assert "transfer-encoding" not in head.lower()
        assert "content-length: 5" in head.lower()

    @pytest.mark.asyncio
    async def test_chunk_extensions_are_accepted(self) -> None:
        raw = (
            b"POST /u HTTP/1.1\r\nHost: ex\r\n"
            b"Transfer-Encoding: chunked\r\n\r\n"
            b"5;ext=1\r\nhello\r\n0\r\n\r\n"
        )
        reader = _reader(raw)
        message = await _server()._read_http_message(reader)
        assert message.endswith("\r\n\r\nhello")
        assert await asyncio.wait_for(reader.read(1024), timeout=0.5) == b""

    @pytest.mark.asyncio
    async def test_trailers_are_consumed_and_next_request_preserved(self) -> None:
        next_req = b"GET /next HTTP/1.1\r\nHost: ex\r\n\r\n"
        raw = (
            b"POST /u HTTP/1.1\r\nHost: ex\r\n"
            b"Transfer-Encoding: chunked\r\n\r\n"
            b"5\r\nhello\r\n0\r\nX-Trailer: v\r\n\r\n"
        ) + next_req
        reader = _reader(raw)
        message = await _server()._read_http_message(reader)
        assert message.endswith("\r\n\r\nhello")
        assert await asyncio.wait_for(reader.read(1024), timeout=0.5) == next_req

    @pytest.mark.asyncio
    @pytest.mark.parametrize("size_token", [b"-1", b"zz", b"0x10", b"1g"])
    async def test_invalid_chunk_size_raises(self, size_token: bytes) -> None:
        raw = (
            b"POST /u HTTP/1.1\r\nHost: ex\r\n"
            b"Transfer-Encoding: chunked\r\n\r\n"
            + size_token
            + b"\r\nhello\r\n0\r\n\r\n"
        )
        with pytest.raises(ValueError):
            await _server()._read_http_message(_reader(raw))

    @pytest.mark.asyncio
    async def test_eof_mid_chunk_raises(self) -> None:
        raw = (
            b"POST /u HTTP/1.1\r\nHost: ex\r\n"
            b"Transfer-Encoding: chunked\r\n\r\n"
            b"5\r\nhe"
        )
        with pytest.raises(ValueError):
            await _server()._read_http_message(_reader(raw))

    @pytest.mark.asyncio
    async def test_eof_before_zero_chunk_raises(self) -> None:
        raw = (
            b"POST /u HTTP/1.1\r\nHost: ex\r\n"
            b"Transfer-Encoding: chunked\r\n\r\n"
            b"5\r\nhello\r\n"
        )
        with pytest.raises(ValueError):
            await _server()._read_http_message(_reader(raw))

    @pytest.mark.asyncio
    async def test_eof_mid_trailers_raises(self) -> None:
        raw = (
            b"POST /u HTTP/1.1\r\nHost: ex\r\n"
            b"Transfer-Encoding: chunked\r\n\r\n"
            b"0\r\nX-Trailer: v\r\n"
        )
        with pytest.raises(ValueError):
            await _server()._read_http_message(_reader(raw))


class TestReadHttpMessageContentLengthOverMax:
    @pytest.mark.asyncio
    async def test_oversized_content_length_is_drained(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(proxy_module, "_MAX_BODY", 8)
        body = b"0123456789ABCDEF"
        next_req = b"GET /next HTTP/1.1\r\nHost: ex\r\n\r\n"
        raw = b"POST /big HTTP/1.1\r\nHost: ex\r\nContent-Length: 16\r\n\r\n" + body + next_req
        reader = _reader(raw)

        message = await _server()._read_http_message(reader)

        assert message.endswith("\r\n\r\n01234567")
        assert "89ABCDEF" not in message
        # The rest of the declared body is drained, so the next request on the
        # keep-alive connection starts with a clean stream (no body garbage).
        remaining = await asyncio.wait_for(reader.read(1024), timeout=0.5)
        assert remaining == next_req


class TestResponseSetCookieSerialization:
    def test_response_to_bytes_emits_each_set_cookie_separately(self) -> None:
        resp = ParsedResponse(
            status=200,
            reason="OK",
            headers={"Content-Type": "text/plain", "Set-Cookie": "b=2; Path=/"},
            body="ok",
            set_cookies=["a=1; Path=/", "b=2; Path=/"],
        )
        raw = ProxyServer._response_to_bytes(resp).decode("utf-8", errors="replace")
        assert _set_cookie_lines(raw) == [
            "Set-Cookie: a=1; Path=/",
            "Set-Cookie: b=2; Path=/",
        ]
        assert raw.endswith("\r\n\r\nok")
        assert "Content-Length: 2" in raw

    def test_response_to_raw_emits_each_set_cookie_separately(self) -> None:
        resp = ParsedResponse(
            status=200,
            reason="OK",
            headers={"Set-Cookie": "b=2; Path=/"},
            body="",
            set_cookies=["a=1; Path=/", "b=2; Path=/"],
        )
        raw = ProxyServer._response_to_raw(resp)
        assert _set_cookie_lines(raw) == [
            "Set-Cookie: a=1; Path=/",
            "Set-Cookie: b=2; Path=/",
        ]

    def test_response_serializers_keep_header_cookie_without_set_cookies(self) -> None:
        resp = ParsedResponse(
            status=200,
            reason="OK",
            headers={"Set-Cookie": "legacy=1"},
            body="",
        )
        assert _set_cookie_lines(ProxyServer._response_to_raw(resp)) == ["Set-Cookie: legacy=1"]
        assert _set_cookie_lines(ProxyServer._response_to_bytes(resp).decode("utf-8", errors="replace")) == [
            "Set-Cookie: legacy=1"
        ]


class TestInterceptedRequestSetCookiePersistence:
    def test_to_dict_from_dict_roundtrip_preserves_set_cookies_and_raw_body(self) -> None:
        raw_body = b"\x00\x01binary-response\xff"
        resp = ParsedResponse(
            status=200,
            reason="OK",
            headers={"Set-Cookie": "b=2"},
            body="ok",
            _raw_body=raw_body,
            set_cookies=["a=1", "b=2"],
        )
        req = InterceptedRequest(
            id="r-cookie",
            method="GET",
            url="http://example.com/",
            headers={"Host": "example.com"},
            body="",
            timestamp=datetime.now(timezone.utc),
            state="forwarded",
            response=resp,
        )
        payload = req.to_dict()
        assert payload["response"]["set_cookies"] == ["a=1", "b=2"]
        # JSON serializable for daemon IPC.
        as_json = json.loads(json.dumps(payload))

        restored = InterceptedRequest.from_dict(as_json)
        assert restored.response is not None
        assert restored.response.set_cookies == ["a=1", "b=2"]
        assert restored.response._raw_body == raw_body

    def test_to_dict_from_dict_roundtrip_preserves_empty_defaults(self) -> None:
        resp = ParsedResponse(status=204, reason="No Content", headers={}, body="")
        req = InterceptedRequest(
            id="r-plain",
            method="GET",
            url="http://example.com/",
            headers={},
            body="",
            timestamp=datetime.now(timezone.utc),
            state="forwarded",
            response=resp,
        )
        payload = req.to_dict()
        restored = InterceptedRequest.from_dict(json.loads(json.dumps(payload)))
        assert restored.response is not None
        assert restored.response.set_cookies == []
        assert restored.response._raw_body is None

    def test_from_dict_legacy_response_without_new_fields(self) -> None:
        legacy = {
            "id": "old",
            "method": "GET",
            "url": "http://example.com/",
            "headers": {},
            "body": "",
            "timestamp": "",
            "state": "forwarded",
            "response": {"status": 200, "reason": "OK", "headers": {}, "body": "hello"},
        }
        restored = InterceptedRequest.from_dict(legacy)
        assert restored.response is not None
        assert restored.response.set_cookies == []
        assert restored.response._raw_body is None
        assert restored.response.body == "hello"
