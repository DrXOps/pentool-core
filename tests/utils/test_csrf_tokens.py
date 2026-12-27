"""Unit tests for pentool/utils/csrf_tokens.py (generic helpers, no site constants)."""

from __future__ import annotations

import pytest

from pentool.utils import csrf_tokens
from pentool.utils.parser import ParsedRequest, ParsedResponse


def _login_form(action: str = "/signin", token: str | None = "_csrf") -> str:
    hidden = '<input type="hidden" name="_csrf" value="tok-1">' if token else ""
    return (
        f'<form method="post" action="{action}">'
        '<input type="text" name="username">'
        '<input type="password" name="password">'
        f"{hidden}</form>"
    )


def test_is_login_page_requires_password_and_login_path_or_action() -> None:
    assert csrf_tokens.is_login_page(200, "http://target.test/signin", _login_form()) is True
    assert csrf_tokens.is_login_page(200, "http://target.test/signin", '<input type="password" name="password">') is True
    # A hidden token alone does not turn a non-login form into a login page.
    assert csrf_tokens.is_login_page(200, "http://target.test/app", _login_form("/app")) is False
    # A form posting to a login path is a login form even on an app URL.
    assert csrf_tokens.is_login_page(200, "http://target.test/app", _login_form("/signin")) is True
    # A login path with a password form and empty action resolves to the path.
    login_php = '<form method="post"><input type="password" name="password"></form>'
    assert csrf_tokens.is_login_page(200, "http://target.test/login.php", login_php) is True


def test_is_login_page_rejects_app_page_with_password_and_hidden_token() -> None:
    # Authenticated app page (e.g. a brute-force form) has username/password and
    # a hidden CSRF token, but neither its URL nor its form action is a login path.
    brute = (
        '<form method="post" action="/vulnerabilities/brute/">'
        '<input type="text" name="username">'
        '<input type="password" name="password">'
        '<input type="hidden" name="_csrf" value="tok-1">'
        "</form>"
    )
    assert csrf_tokens.is_login_page(200, "http://target.test/vulnerabilities/brute/", brute) is False

    profile = (
        '<form method="post" action="/auth/profile">'
        '<input type="password" name="password">'
        '<input type="hidden" name="_csrf" value="tok-2">'
        "</form>"
    )
    assert csrf_tokens.is_login_page(200, "http://target.test/auth/profile", profile) is False
    # Empty action resolves to the current (non-login) path.
    empty_action = (
        "<form method='post'>"
        "<input type='password' name='password'>"
        "<input type='hidden' name='_csrf' value='tok-3'>"
        "</form>"
    )
    assert csrf_tokens.is_login_page(200, "http://target.test/auth/profile", empty_action) is False


@pytest.mark.asyncio
async def test_is_login_page_uses_final_url_after_redirect() -> None:
    from unittest.mock import AsyncMock, MagicMock

    from pentool.utils.http_client import HTTPClient

    resp = MagicMock()
    resp.status = 200
    resp.reason = "OK"
    resp.charset = "utf-8"
    resp.headers = {"content-type": "text/html"}
    resp.read = AsyncMock(return_value=b'<form method="post"><input type="password" name="password"></form>')
    resp.url = "http://target.test/login"
    session = MagicMock()
    cm = MagicMock()
    cm.__aenter__ = AsyncMock(return_value=resp)
    cm.__aexit__ = AsyncMock(return_value=False)
    session.request = MagicMock(return_value=cm)
    session.closed = False
    session.close = AsyncMock()
    client = HTTPClient()
    client._session = session
    parsed = await client.send(ParsedRequest(method="GET", url="http://target.test/app", headers={}))
    assert parsed.url == "http://target.test/login"
    assert csrf_tokens.is_login_page(parsed.status, parsed.url, parsed.body) is True


def test_is_login_page_rejects_path_and_name_false_positives() -> None:
    # /auth/app is not a login path and the form has no password+token pair.
    auth_app = '<form method="post" action="/auth/app"><input type="hidden" name="_csrf" value="t"></form>'
    assert csrf_tokens.is_login_page(200, "http://target.test/auth/app", auth_app) is False
    # /signup is registration, even with a password input / token.
    signup = (
        '<form method="post" action="/signup">'
        '<input type="password" name="password">'
        '<input type="hidden" name="_csrf" value="t"></form>'
    )
    assert csrf_tokens.is_login_page(200, "http://target.test/signup", signup) is False
    # A password-like field name prefix must not be mistaken for a password field.
    passive = '<form method="post" action="/app"><input type="text" name="passive_scan" value="1"></form>'
    assert csrf_tokens.is_login_page(200, "http://target.test/app", passive) is False
    # Password field without token on a non-login path is not a login page.
    app_pwd = '<form method="post" action="/app"><input type="password" name="new_password"></form>'
    assert csrf_tokens.is_login_page(200, "http://target.test/app", app_pwd) is False


def test_extract_hidden_fields_action_matching_normalizes_url() -> None:
    page_url = "http://target.test/app/"
    html = (
        '<form method="post" action="/app/?x=1">'
        '<input type="hidden" name="_csrf" value="fresh"></form>'
        '<form method="post" action="/other"><input type="hidden" name="_csrf" value="wrong"></form>'
    )
    # Default port, query and trailing slash do not prevent matching.
    hidden = csrf_tokens.extract_hidden_fields(html, page_url, action_url="http://target.test:80/app")
    assert hidden == {"_csrf": "fresh"}
    # Path fallback when the host differs but the action path matches.
    hidden_fallback = csrf_tokens.extract_hidden_fields(html, page_url, action_url="http://other.test/app?y=2")
    assert hidden_fallback == {"_csrf": "fresh"}


def test_action_key_ignores_default_port_query_and_trailing_slash() -> None:
    key = csrf_tokens.action_key("http://target.test:80/app/?q=1")
    assert key == csrf_tokens.action_key("http://TARGET.test/app")
    assert key == "http://target.test/app"
    assert csrf_tokens.action_key("https://target.test:443/app/") == "https://target.test/app"
    assert csrf_tokens.action_key("http://target.test:8080/app") == "http://target.test:8080/app"


def test_update_form_body_replaces_only_matched_value() -> None:
    body = "a=hello+world&_csrf=old&b=%2Fpath"
    updated, changed = csrf_tokens.update_form_body(body, {"_csrf": "new token"})
    assert changed is True
    assert updated == "a=hello+world&_csrf=new+token&b=%2Fpath"

    same, changed_same = csrf_tokens.update_form_body(body, {"_csrf": "old"})
    assert changed_same is False
    assert same == body

    skipped, changed_skip = csrf_tokens.update_form_body(body, {"_csrf": "new token"}, skip_fields=("_CSRF",))
    assert changed_skip is False
    assert skipped == body


def test_form_refresh_headers_drops_post_body_headers() -> None:
    req = ParsedRequest(
        method="POST",
        url="http://target.test/app",
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "Content-Length": "42",
            "Cookie": "sid=abc",
            "User-Agent": "ua",
        },
        body="q=1&_csrf=old",
    )
    headers = csrf_tokens.form_refresh_headers(req)
    assert "Content-Type" not in headers
    assert "Content-Length" not in headers
    assert headers["Cookie"] == "sid=abc"
    assert headers["User-Agent"] == "ua"


class _FakeGetClient:
    def __init__(self, body: str) -> None:
        self.body = body
        self.calls: list[tuple] = []

    async def get(self, url, headers=None, **kwargs):
        self.calls.append((url, dict(headers or {}), kwargs))
        return ParsedResponse(status=200, headers={}, body=self.body, url=url)


@pytest.mark.asyncio
async def test_refresh_form_post_gets_without_post_headers_and_updates_body() -> None:
    client = _FakeGetClient(_login_form("/app", token="_csrf"))
    req = ParsedRequest(
        method="POST",
        url="http://target.test/app",
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "Content-Length": "13",
            "Cookie": "sid=abc",
        },
        body="q=1&_csrf=old",
    )
    refreshed, changed = await csrf_tokens.refresh_form_post(client, req)
    assert changed is True
    assert getattr(refreshed, "body", "") == "q=1&_csrf=tok-1"
    assert client.calls, "refresh GET was not issued"
    _url, headers, _kwargs = client.calls[0]
    assert "Content-Type" not in headers
    assert "Content-Length" not in headers
    assert headers.get("Cookie") == "sid=abc"


@pytest.mark.asyncio
async def test_refresh_form_post_skips_non_form_and_token_less_requests() -> None:
    client = _FakeGetClient(_login_form("/app"))
    get_req = ParsedRequest(method="GET", url="http://target.test/app", headers={}, body="")
    assert (await csrf_tokens.refresh_form_post(client, get_req)) == (get_req, False)
    plain_post = ParsedRequest(
        method="POST",
        url="http://target.test/app",
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        body="q=1",
    )
    assert (await csrf_tokens.refresh_form_post(client, plain_post)) == (plain_post, False)
    assert client.calls == []
