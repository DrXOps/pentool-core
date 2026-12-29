"""Tests for the shared response-header helper (pentool.utils.headers)."""

from __future__ import annotations

from types import SimpleNamespace

from pentool.utils.headers import response_header


class _Headers:
    def __init__(self, items) -> None:
        self._items = items

    def items(self):
        return list(self._items)


class TestResponseHeader:
    def test_case_insensitive_lookup(self) -> None:
        response = SimpleNamespace(headers={"Location": "/next"})
        assert response_header(response, "location") == "/next"

    def test_missing_header_or_response_is_empty(self) -> None:
        assert response_header(SimpleNamespace(headers={}), "Location") == ""
        assert response_header(SimpleNamespace(), "Location") == ""
        assert response_header(None, "Location") == ""

    def test_list_value_returns_first_item(self) -> None:
        assert response_header(SimpleNamespace(headers={"Set-Cookie": ["a=1", "b=2"]}), "set-cookie") == "a=1"
        assert response_header(SimpleNamespace(headers={"Set-Cookie": []}), "set-cookie") == ""

    def test_tuple_value_returns_first_item(self) -> None:
        assert response_header(SimpleNamespace(headers={"X-Test": ("one", "two")}), "x-test") == "one"

    def test_items_iterable_headers(self) -> None:
        response = SimpleNamespace(headers=_Headers([("Location", "/x")]))
        assert response_header(response, "LOCATION") == "/x"

    def test_broken_items_returns_empty(self) -> None:
        class _Broken:
            def items(self):
                raise RuntimeError("boom")

        assert response_header(SimpleNamespace(headers=_Broken()), "Location") == ""

    def test_auth_login_and_csrf_tokens_delegate_to_shared_helper(self) -> None:
        from pentool.utils import auth_login, csrf_tokens

        assert auth_login.response_header is response_header
        assert csrf_tokens.response_header is response_header
        assert not hasattr(auth_login, "_get_header")
        assert not hasattr(csrf_tokens, "_header_value")
