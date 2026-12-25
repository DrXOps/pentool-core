"""Spider safety: never crawl logout/session-destructive or auth links.

The after2 bench showed authenticated crawls hitting ``/logout.php`` first,
invalidating the verified bootstrap session; every later page/probe then
redirected to the login page (1342 B) and DVWA/bWAPP detection was 0.
"""

from __future__ import annotations

from unittest.mock import AsyncMock

import pytest

from pentool.modules.spider import AsyncSpider, SpiderResult, _link_cpu_work


def test_link_work_rejects_logout_and_auth_entry_links() -> None:
    ok, url, _norm = _link_cpu_work("/logout.php", "http://lab.test/vulnerabilities/", "lab.test", True)
    assert ok is False and url == ""
    ok, url, _norm = _link_cpu_work("/logout.php", "http://lab.test/portal.php", "lab.test", True)
    assert ok is False
    # Fabricated relative login.php under the current page is also noise.
    ok, url, _norm = _link_cpu_work("login.php", "http://lab.test/vulnerabilities/ai/", "lab.test", True)
    assert ok is False
    ok, url, _norm = _link_cpu_work("/login.php", "http://lab.test/index.php", "lab.test", True)
    assert ok is False
    ok, url, _norm = _link_cpu_work("/signin", "http://lab.test/", "lab.test", True)
    assert ok is False
    # Non-auth app pages that merely contain "auth" in the name stay crawlable.
    ok, url, _norm = _link_cpu_work("/vulnerabilities/authbypass/", "http://lab.test/", "lab.test", True)
    assert ok is True and url.endswith("/vulnerabilities/authbypass/")


def test_parse_html_drops_logout_and_login_links_and_logout_forms() -> None:
    spider = AsyncSpider()
    html = """<html><body>
    <a href="/page">Page</a>
    <a href="/logout.php">Logout</a>
    <a href="/login.php">Login</a>
    <a href="login.php">Fabricated relative login</a>
    <form action="/logout.php" method="post"><input name="x" value="1"></form>
    <form action="/login.php" method="post"><input name="username" value="u"></form>
    <form action="/search" method="get"><input name="q" value="test"></form>
    </body></html>"""
    links, forms, _js = spider._parse_html(html, "http://lab.test/", "lab.test")
    assert any("/page" in link for link in links)
    assert not any("logout" in link.lower() for link in links)
    assert not any("login" in link.lower() for link in links)
    assert [form.action for form in forms] == ["http://lab.test/search"]


def test_parse_html_form_without_action_uses_page_url() -> None:
    spider = AsyncSpider()
    html = """<html><body>
    <form method="post"><input name="ip" value="127.0.0.1"></form>
    </body></html>"""
    _links, forms, _js = spider._parse_html(html, "http://lab.test/vulnerabilities/exec/", "lab.test")
    assert len(forms) == 1
    assert forms[0].action == "http://lab.test/vulnerabilities/exec/"
    assert "login.php" not in forms[0].action


@pytest.mark.asyncio
async def test_fetch_page_skips_session_destructive_url_without_request() -> None:
    spider = AsyncSpider()
    session = AsyncMock()
    result = SpiderResult(base_url="http://lab.test/")
    links = await spider._fetch_page(
        session,
        "http://lab.test/logout.php",
        0,
        result,
        "lab.test",
        AsyncMock(),
    )
    assert links == []
    session.get.assert_not_called()
    assert result.errors == []
