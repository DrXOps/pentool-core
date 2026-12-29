"""Unit tests: utils/parser.py

Covers: ParsedRequest, ParsedResponse, parse_http_request,
           parse_http_response, build_http_request.
"""

from __future__ import annotations

import pytest

from pentool.utils.parser import (
    ParsedRequest,
    ParsedResponse,
    build_http_request,
    build_http_response,
    parse_http_request,
    parse_http_response,
    response_raw_from_parsed,
)


class TestParsedRequest:
    def test_host_from_url(self) -> None:
        req = ParsedRequest(method="GET", url="http://example.com/path")
        assert req.host == "example.com"

    def test_host_from_url_with_port(self) -> None:
        req = ParsedRequest(method="GET", url="http://example.com:8080/path")
        assert req.host == "example.com:8080"

    def test_host_from_header_fallback(self) -> None:
        req = ParsedRequest(method="GET", url="/path", headers={"Host": "fallback.com"})
        assert req.host == "fallback.com"

    def test_path_simple(self) -> None:
        req = ParsedRequest(method="GET", url="http://example.com/api/users")
        assert req.path == "/api/users"

    def test_path_with_query(self) -> None:
        req = ParsedRequest(method="GET", url="http://example.com/api?page=1&limit=10")
        assert "page=1" in req.path
        assert "limit=10" in req.path

    def test_path_default_slash(self) -> None:
        req = ParsedRequest(method="GET", url="http://example.com")
        assert req.path == "/"

    def test_is_https_true(self) -> None:
        req = ParsedRequest(method="GET", url="https://example.com/secure")
        assert req.is_https is True

    def test_is_https_false(self) -> None:
        req = ParsedRequest(method="GET", url="http://example.com/plain")
        assert req.is_https is False

    def test_default_body_empty(self) -> None:
        req = ParsedRequest(method="GET", url="http://example.com")
        assert req.body == ""

    def test_default_headers_empty(self) -> None:
        req = ParsedRequest(method="GET", url="http://example.com")
        assert req.headers == {}


class TestParsedResponse:
    def test_basic_fields(self) -> None:
        resp = ParsedResponse(status=200, reason="OK", body="hello")
        assert resp.status == 200
        assert resp.reason == "OK"
        assert resp.body == "hello"

    def test_default_http_version(self) -> None:
        resp = ParsedResponse(status=404)
        assert resp.http_version == "HTTP/1.1"

    def test_default_body_empty(self) -> None:
        resp = ParsedResponse(status=204)
        assert resp.body == ""


class TestResponseRawFromParsed:
    """response_raw_from_parsed — local replacement for PRO format_response_raw,
    which was broken on aiohttp >= 3.14 (missing 'stream_writer')."""

    def test_builds_full_raw(self) -> None:
        resp = ParsedResponse(
            status=200,
            reason="OK",
            headers={"Content-Type": "text/html", "Server": "nginx"},
            body="hello",
            _raw_body=b"hello",
        )
        raw = response_raw_from_parsed(resp)
        assert raw == "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nServer: nginx\r\n\r\nhello"

    def test_uses_raw_body_bytes(self) -> None:
        # _raw_body wins over the decoded body (raw wire bytes preserved
        # through encode); the result string contains the raw bytes text.
        resp = ParsedResponse(status=200, reason="OK", body="decoded", _raw_body=b"WIRE-BYTES")
        raw = response_raw_from_parsed(resp)
        assert "WIRE-BYTES" in raw
        assert "decoded" not in raw

    def test_uses_body_when_no_raw_body(self) -> None:
        resp = ParsedResponse(status=204, reason="No Content", body="")
        raw = response_raw_from_parsed(resp)
        assert raw == "HTTP/1.1 204 No Content\r\n\r\n"

    def test_no_reason_omits_it(self) -> None:
        resp = ParsedResponse(status=500, headers={"X-Err": "1"}, body="boom")
        raw = response_raw_from_parsed(resp)
        assert raw.startswith("HTTP/1.1 500\r\n")
        assert "X-Err: 1\r\n" in raw

    def test_binary_body_is_replaced_not_crashing(self) -> None:
        # A truly binary _raw_body decodes with errors='replace' (no crash),
        # matching the str-typed response_raw contract.
        resp = ParsedResponse(status=200, body="", _raw_body=b"\x89PNG\r\n\x1a\n")
        raw = response_raw_from_parsed(resp)
        assert raw.startswith("HTTP/1.1 200")


class TestParseHttpRequest:
    def test_simple_get(self) -> None:
        raw = "GET /path HTTP/1.1\r\nHost: example.com\r\n\r\n"
        req = parse_http_request(raw)
        assert req.method == "GET"
        assert req.headers.get("Host") == "example.com"

    def test_post_with_body(self) -> None:
        raw = 'POST /login HTTP/1.1\r\nHost: example.com\r\nContent-Type: application/json\r\n\r\n{"user":"admin"}'
        req = parse_http_request(raw)
        assert req.method == "POST"
        assert req.body == '{"user":"admin"}'

    def test_headers_parsed(self) -> None:
        raw = "GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: TestAgent\r\nAccept: */*\r\n\r\n"
        req = parse_http_request(raw)
        assert req.headers["User-Agent"] == "TestAgent"
        assert req.headers["Accept"] == "*/*"

    def test_empty_body_get(self) -> None:
        raw = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
        req = parse_http_request(raw)
        assert req.body == ""

    def test_method_uppercase(self) -> None:
        raw = "get / HTTP/1.1\r\nHost: x.com\r\n\r\n"
        req = parse_http_request(raw)
        assert req.method == "GET"

    def test_empty_string_raises(self) -> None:
        with pytest.raises(ValueError):
            parse_http_request("")

    def test_lf_only_separator(self) -> None:
        """Support for \\n without \\r."""
        raw = "GET / HTTP/1.1\nHost: example.com\n\n"
        req = parse_http_request(raw)
        assert req.method == "GET"

    def test_multiline_body(self) -> None:
        raw = "POST /data HTTP/1.1\r\nHost: example.com\r\n\r\nline1\r\nline2\r\nline3"
        req = parse_http_request(raw)
        assert "line1" in req.body
        assert "line3" in req.body

    def test_plain_get_empty_body(self) -> None:
        raw = "GET / HTTP/1.1\r\nHost: x\r\n\r\n"
        req = parse_http_request(raw)
        assert req.method == "GET"
        assert req.headers == {"Host": "x"}
        assert req.body == ""

    def test_leading_blank_lines_ignored(self) -> None:
        """Characterizing: leading empty lines before the request line are skipped."""
        raw = "\r\n\nGET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
        req = parse_http_request(raw)
        assert req.method == "GET"
        assert req.headers.get("Host") == "example.com"
        assert req.body == ""

    def test_header_whitespace_normalized(self) -> None:
        """Characterizing: request line and headers are trimmed as before."""
        raw = "  GET /path HTTP/1.1  \r\nHost:  example.com  \r\nX-Test:  val  \r\n\r\n"
        req = parse_http_request(raw)
        assert req.method == "GET"
        assert req.url == "http://example.com/path"
        assert req.headers == {"Host": "example.com", "X-Test": "val"}

    @pytest.mark.parametrize(
        "body",
        ["abc\n", " abc", "body\n\n", "  body with trailing \n "],
    )
    def test_body_preserved_verbatim(self, body: str) -> None:
        """FX-CORE-20: leading/trailing whitespace and newlines of the body survive."""
        raw = "POST / HTTP/1.1\r\nHost: example.com\r\n\r\n" + body
        req = parse_http_request(raw)
        assert req.body == body

    def test_roundtrip_preserves_body(self) -> None:
        body = "  body with trailing \n "
        raw = (
            "POST /submit HTTP/1.1\r\n"
            "Host: example.com\r\n"
            f"Content-Length: {len(body.encode())}\r\n"
            "User-Agent: ua\r\n"
            "Accept: */*\r\n"
            "Accept-Language: en\r\n"
            "Connection: close\r\n"
            "\r\n" + body
        )
        req = parse_http_request(raw)
        assert req.body == body
        assert build_http_request(req) == raw


class TestParseHttpResponse:
    def test_simple_200(self) -> None:
        raw = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html/>"
        resp = parse_http_response(raw)
        assert resp.status == 200
        assert resp.reason == "OK"
        assert resp.body == "<html/>"

    def test_404_response(self) -> None:
        raw = "HTTP/1.1 404 Not Found\r\n\r\n"
        resp = parse_http_response(raw)
        assert resp.status == 404

    def test_headers_parsed(self) -> None:
        raw = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Custom: value\r\n\r\n{}"
        resp = parse_http_response(raw)
        assert resp.headers.get("Content-Type") == "application/json"
        assert resp.headers.get("X-Custom") == "value"

    def test_empty_body(self) -> None:
        raw = "HTTP/1.1 204 No Content\r\n\r\n"
        resp = parse_http_response(raw)
        assert resp.body == ""

    def test_http_version_preserved(self) -> None:
        raw = "HTTP/1.0 200 OK\r\n\r\nbody"
        resp = parse_http_response(raw)
        assert resp.http_version == "HTTP/1.0"

    def test_leading_blank_lines_ignored(self) -> None:
        """Characterizing: leading empty lines before the status line are skipped."""
        raw = "\r\n\nHTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nbody"
        resp = parse_http_response(raw)
        assert resp.status == 200
        assert resp.headers == {"Content-Type": "text/plain"}
        assert resp.body == "body"

    def test_header_whitespace_normalized(self) -> None:
        """Characterizing: status line and headers are trimmed as before."""
        raw = "  HTTP/1.1 200 OK  \r\nX-Test:  val  \r\nSet-Cookie:  a=1  \r\n\r\n"
        resp = parse_http_response(raw)
        assert resp.status == 200
        assert resp.reason == "OK"
        assert resp.headers == {"X-Test": "val", "Set-Cookie": "a=1"}
        assert resp.set_cookies == ["a=1"]

    @pytest.mark.parametrize(
        "body",
        ["abc\n", " abc", "body\n\n", "  body with trailing \n "],
    )
    def test_body_preserved_verbatim(self, body: str) -> None:
        """FX-CORE-20: response body whitespace/newlines survive parsing."""
        raw = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n" + body
        resp = parse_http_response(raw)
        assert resp.body == body

    def test_roundtrip_preserves_body(self) -> None:
        body = "  body with trailing \n "
        raw = f"HTTP/1.1 200 OK\r\nX: 1\r\nContent-Length: {len(body.encode())}\r\n\r\n" + body
        resp = parse_http_response(raw)
        assert resp.body == body
        assert build_http_response(resp) == raw
