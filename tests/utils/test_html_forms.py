"""Unit tests for the core HTML form parser (no invented actions)."""

from __future__ import annotations

from pentool.utils.html_forms import parse_html_forms


def test_form_without_action_uses_page_url() -> None:
    forms = parse_html_forms(
        '<form method="post"><input name="ip" value="127.0.0.1"></form>',
        "http://lab.test/vulnerabilities/exec/",
    )
    assert len(forms) == 1
    assert forms[0].action == "http://lab.test/vulnerabilities/exec/"
    assert "login.php" not in forms[0].action


def test_relative_login_action_is_real_html_resolution_not_invented() -> None:
    forms = parse_html_forms(
        '<form method="post" action="login.php"><input name="username"></form>',
        "http://lab.test/vulnerabilities/ai/",
    )
    assert forms[0].action == "http://lab.test/vulnerabilities/ai/login.php"


def test_form_fields_include_hidden_and_submit_but_skip_unnamed() -> None:
    forms = parse_html_forms(
        '<form method="post" action="/search">'
        '<input type="hidden" name="csrf" value="tok">'
        '<input type="text" name="q" value="x">'
        '<input type="submit" value="Go">'
        '<input type="text">'
        "</form>",
        "http://lab.test/",
    )
    fields = {field.name: (field.type, field.value) for field in forms[0].fields}
    assert fields == {"csrf": ("hidden", "tok"), "q": ("text", "x")}
