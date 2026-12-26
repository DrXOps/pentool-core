"""Unit tests for pentool/utils/auth_login.py.

Covers the pure HTML/Set-Cookie parsers (no network) plus the login flow
orchestrated over a fake http_client (no real HTTP).
"""

from __future__ import annotations

from unittest.mock import AsyncMock

import pytest

from pentool.utils.auth_login import (
    build_session_headers,
    extract_phpsessid,
    extract_user_token,
)

# ── pure parsers ─────────────────────────────────────────────────────────────


class TestExtractUserToken:
    def test_normal_attribute_order(self) -> None:
        html = "<input type='hidden' name='user_token' value='0123456789abcdef0123456789abcdef'>"
        assert extract_user_token(html) == "0123456789abcdef0123456789abcdef"

    def test_reversed_attribute_order(self) -> None:
        html = '<input value="00112233445566778899aabbccddeeff" name="user_token">'
        assert extract_user_token(html) == "00112233445566778899aabbccddeeff"

    def test_missing_returns_none(self) -> None:
        assert extract_user_token("<html><body>no form</body></html>") is None

    def test_non_hex_token_ignored(self) -> None:
        html = "<input name='user_token' value='NOTAHEXVALUE123456789'>"
        assert extract_user_token(html) is None


class TestExtractPhpsessid:
    def test_from_string(self) -> None:
        assert extract_phpsessid("PHPSESSID=abc123; path=/; httponly") == "abc123"

    def test_from_list(self) -> None:
        assert (
            extract_phpsessid(
                [
                    "lang=en; path=/",
                    "PHPSESSID=xyz789; path=/",
                ]
            )
            == "xyz789"
        )

    def test_from_mixed_multi_cookie_selects_phpsessid_and_last_value(self) -> None:
        cookies = [
            "security=impossible; path=/; HttpOnly",
            "PHPSESSID=first; path=/",
            "PHPSESSID=latest; path=/",
        ]
        assert extract_phpsessid(cookies) == "latest"
        assert extract_phpsessid("a=1; path=/, PHPSESSID=commaSid; path=/") == "commaSid"
        assert extract_phpsessid("path=/; phpsessid=lower; HttpOnly") == "lower"

    def test_missing_returns_none(self) -> None:
        assert extract_phpsessid("lang=en; path=/") is None


# ── login flow over a fake http_client ───────────────────────────────────────

_LICENSE_BODY = "<html><body>Login</body></html>"


def _ok_response(status: int, body: str = "", headers=None, set_cookies=None):
    from pentool.utils.parser import ParsedResponse

    return ParsedResponse(
        status=status,
        headers=headers or {},
        body=body,
        set_cookies=list(set_cookies or []),
    )


class _FakeClient:
    """Scripted http_client.send returning staged responses in order."""

    def __init__(self, responses):
        self._responses = list(responses)
        self.sent: list = []
        self.send = AsyncMock(side_effect=self._handle)
        self.closed = False

    async def _handle(self, request):
        self.sent.append(request)
        if not self._responses:
            return _ok_response(500)
        return self._responses.pop(0)

    async def close(self):
        self.closed = True


class TestBuildSessionHeaders:
    @pytest.mark.asyncio
    async def test_successful_login_returns_cookie(self) -> None:
        client = _FakeClient(
            [
                # GET /login.php -> 200 + Set-Cookie + CSRF token in body
                _ok_response(200, _LICENSE_BODY, {"Set-Cookie": "PHPSESSID=sess1; path=/"}),
                # POST /login.php -> 200 (accepted)
                _ok_response(200, "", {"Set-Cookie": "PHPSESSID=sess2; path=/"}),
                # GET /index.php -> 200 (logged in)
                _ok_response(200, "<html>index</html>"),
            ]
        )
        import pentool.utils.auth_login as al

        # Patch the CSRF parser so we don't depend on DVWA HTML shape; the real
        # extract_phpsessid reads Set-Cookie as the production flow does.
        orig_token = al.extract_user_token
        al.extract_user_token = lambda html: "0123456789abcdef0123456789abcdef"
        try:
            headers = await build_session_headers(
                url="http://dvwa.local:7474",
                username="admin",
                password="password",
                use_cache=False,
                http_client=client,
            )
        finally:
            al.extract_user_token = orig_token

        assert "Cookie" in headers
        # After the POST the session id may rotate; the final cookie reflects
        # the re-read Set-Cookie (sess2).
        assert "PHPSESSID=sess2" in headers["Cookie"], headers

    @pytest.mark.asyncio
    async def test_redirect_to_login_raises(self) -> None:
        import pentool.utils.auth_login as al

        client = _FakeClient(
            [
                _ok_response(200, _LICENSE_BODY, {"Set-Cookie": "PHPSESSID=badsess; path=/"}),
                _ok_response(302, "", {"Location": "/login.php"}),
                _ok_response(302, "", {"Location": "/login.php"}),
            ]
        )
        orig = al.extract_user_token
        al.extract_user_token = lambda html: "0123456789abcdef0123456789abcdef"
        try:
            with pytest.raises(RuntimeError, match="login.php"):
                await build_session_headers(
                    url="http://x.local",
                    username="u",
                    password="p",
                    use_cache=False,
                    http_client=client,
                )
        finally:
            al.extract_user_token = orig

    @pytest.mark.asyncio
    async def test_owned_client_is_closed(self) -> None:
        """When no http_client is supplied, build_session_headers creates its
        own and closes it (no leaked connection)."""
        from unittest.mock import patch

        import pentool.utils.auth_login as al

        closed_by_app = []

        class _OwnedClient:
            def __init__(self, *a, **k):
                self.closed = False

            async def send(self, request):
                return _ok_response(200, "", {"Set-Cookie": "PHPSESSID=own; path=/"})

            async def close(self):
                self.closed = True
                closed_by_app.append(True)

        orig_token = al.extract_user_token
        al.extract_user_token = lambda html: "0123456789abcdef0123456789abcdef"
        try:
            al._SESSION_CACHE.clear()
            with patch("pentool.utils.http_client.HTTPClient", _OwnedClient):
                await build_session_headers(
                    url="http://own.local",
                    username="u",
                    password="p",
                    use_cache=False,
                )
        finally:
            al.extract_user_token = orig_token

        assert closed_by_app, "owned HTTPClient was not closed (connection leak)"


_DVWA_FORM = (
    '<form method="post" action="/login.php">'
    '<input type="hidden" name="user_token" value="0123456789abcdef0123456789abcdef">'
    '<input type="text" name="username">'
    '<input type="password" name="password">'
    '<input type="submit" name="Login" value="Login">'
    "</form>"
)
_BWAPP_FORM = (
    '<form method="post" action="login.php">'
    '<input type="text" name="login">'
    '<input type="password" name="password">'
    '<select name="security_level"><option value="0">low</option></select>'
    '<input type="submit" name="form" value="submit">'
    "</form>"
)


@pytest.mark.asyncio
async def test_multi_set_cookie_headers_preserved_and_trailing_slash_urls_normalized() -> None:
    client = _FakeClient(
        [
            _ok_response(
                200,
                _DVWA_FORM,
                headers={"Set-Cookie": "security=impossible; path=/"},
                set_cookies=[
                    "security=impossible; path=/; HttpOnly",
                    "PHPSESSID=first; path=/",
                    "PHPSESSID=latest; path=/",
                ],
            ),
            _ok_response(200, "", set_cookies=["PHPSESSID=rotated; path=/"]),
            _ok_response(200, "<html><body>Welcome admin</body></html>"),
        ]
    )
    headers = await build_session_headers(
        url="http://127.0.0.1:8080/",
        username="admin",
        password="password",
        use_cache=False,
        http_client=client,
    )
    assert headers == {"Cookie": "PHPSESSID=rotated"}
    login_get, login_post, index_get = client.sent
    assert login_get.url == "http://127.0.0.1:8080/login.php"
    assert login_post.url == "http://127.0.0.1:8080/login.php"
    assert index_get.url == "http://127.0.0.1:8080/index.php"
    assert login_post.headers["Cookie"] == "PHPSESSID=latest"
    assert "username=admin" in login_post.body
    assert "password=password" in login_post.body
    assert "Login=Login" in login_post.body
    assert "user_token=0123456789abcdef0123456789abcdef" in login_post.body
    assert index_get.headers["Cookie"] == "PHPSESSID=rotated"


@pytest.mark.asyncio
async def test_bwapp_login_fields_inferred_from_html_form() -> None:
    client = _FakeClient(
        [
            _ok_response(200, _BWAPP_FORM, headers={"Set-Cookie": "PHPSESSID=bee1; path=/"}),
            _ok_response(200, "welcome", set_cookies=["PHPSESSID=bee2; path=/"]),
            _ok_response(200, "<html><body>Welcome Bee</body></html>"),
        ]
    )
    headers = await build_session_headers(
        url="https://bwapp.test",
        username="bee",
        password="bug",
        use_cache=False,
        http_client=client,
    )
    assert headers == {"Cookie": "PHPSESSID=bee2"}
    post = client.sent[1]
    assert post.url == "https://bwapp.test/login.php"
    assert "login=bee" in post.body
    assert "password=bug" in post.body
    assert "form=submit" in post.body
    assert "security_level=0" in post.body
    assert "username=" not in post.body
    assert "Login=Login" not in post.body


@pytest.mark.asyncio
async def test_explicit_login_fields_override_inferred_names() -> None:
    form = (
        '<form method="post" action="/signin">'
        '<input type="text" name="user_id">'
        '<input type="password" name="passcode">'
        '<input type="hidden" name="csrf" value="abc">'
        "</form>"
    )
    client = _FakeClient(
        [
            _ok_response(200, form, headers={"Set-Cookie": "PHPSESSID=x1"}),
            _ok_response(200, "", headers={"Set-Cookie": "PHPSESSID=x2"}),
            _ok_response(200, "<html>ok</html>"),
        ]
    )
    headers = await build_session_headers(
        url="https://app.test",
        username="alice",
        password="secret",
        login_fields={"user_id": "{username}", "passcode": "{password}"},
        use_cache=False,
        http_client=client,
    )
    assert headers == {"Cookie": "PHPSESSID=x2"}
    post = client.sent[1]
    assert post.url == "https://app.test/signin"
    assert "user_id=alice" in post.body
    assert "passcode=secret" in post.body
    assert "csrf=abc" in post.body


@pytest.mark.asyncio
async def test_json_login_returns_bearer_token_and_can_fail_honestly() -> None:
    client = _FakeClient([_ok_response(200, '{"auth_token": "jwt-123"}')])
    headers = await build_session_headers(
        url="http://vampi.test/",
        username="name1",
        password="pass1",
        login_type="json",
        login_path="/users/v1/login",
        use_cache=False,
        http_client=client,
    )
    assert headers == {"Authorization": "Bearer jwt-123"}
    sent = client.sent[0]
    assert sent.method == "POST"
    assert sent.url == "http://vampi.test/users/v1/login"
    assert sent.headers["Content-Type"] == "application/json"
    assert sent.body == '{"username": "name1", "password": "pass1"}'

    bad = _FakeClient([_ok_response(200, '{"auth_token": ""}')])
    with pytest.raises(RuntimeError, match="no token"):
        await build_session_headers(
            url="http://vampi.test/",
            username="name1",
            password="pass1",
            login_type="json",
            login_path="/users/v1/login",
            use_cache=False,
            http_client=bad,
        )


@pytest.mark.asyncio
async def test_login_failure_with_200_login_page_is_rejected() -> None:
    client = _FakeClient(
        [
            _ok_response(200, _BWAPP_FORM, headers={"Set-Cookie": "PHPSESSID=anon1"}),
            _ok_response(200, "login failed", headers={"Set-Cookie": "PHPSESSID=anon2"}),
            _ok_response(200, "<html><body><form><input type='password' name='password'></form></body></html>"),
        ]
    )
    with pytest.raises(RuntimeError, match="login page returned"):
        await build_session_headers(
            url="https://bwapp.test",
            username="bee",
            password="wrong",
            use_cache=False,
            http_client=client,
        )


@pytest.mark.asyncio
async def test_lowercase_set_cookie_header_is_parsed() -> None:
    client = _FakeClient(
        [
            _ok_response(200, "", headers={"set-cookie": "PHPSESSID=lower1; path=/"}),
            _ok_response(200, "", headers={"set-cookie": "PHPSESSID=lower2; path=/"}),
            _ok_response(200, "<html>index</html>"),
        ]
    )
    headers = await build_session_headers(
        url="https://app.test",
        username="u",
        password="p",
        use_cache=False,
        http_client=client,
    )
    assert headers == {"Cookie": "PHPSESSID=lower2"}


@pytest.mark.asyncio
async def test_password_like_field_name_does_not_look_like_login_page() -> None:
    client = _FakeClient(
        [
            _ok_response(200, _BWAPP_FORM, headers={"Set-Cookie": "PHPSESSID=ok1"}),
            _ok_response(200, "", headers={"Set-Cookie": "PHPSESSID=ok2"}),
            _ok_response(200, '<html><form><input name="passive_scan" value="1"></form></html>'),
        ]
    )
    headers = await build_session_headers(
        url="https://app.test",
        username="u",
        password="p",
        use_cache=False,
        http_client=client,
    )
    assert headers == {"Cookie": "PHPSESSID=ok2"}
