"""Minimal stdlib HTML form parser used by auth_login and ScanService.

Extracts ``<form>`` elements and their input/button/select/textarea fields so
login flows can use the real field names (DVWA ``username/password/Login``,
bWAPP ``login/password/form``) and the scanner can turn fetched HTML forms into
POST seed requests without depending on a full DOM parser.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from html import unescape
from urllib.parse import urljoin

_ATTR_RE = re.compile(
    r"""([a-zA-Z_:][-a-zA-Z0-9_:.]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""",
    re.S,
)
_FORM_RE = re.compile(r"<form\b([^>]*)>(.*?)</form>", re.I | re.S)
_INPUT_RE = re.compile(r"<input\b([^>]*)>", re.I | re.S)
_BUTTON_RE = re.compile(r"<button\b([^>]*)>(.*?)</button>", re.I | re.S)
_SELECT_RE = re.compile(r"<select\b([^>]*)>(.*?)</select>", re.I | re.S)
_TEXTAREA_RE = re.compile(r"<textarea\b([^>]*)>(.*?)</textarea>", re.I | re.S)
_OPTION_RE = re.compile(r"<option\b([^>]*)>(.*?)</option>", re.I | re.S)


@dataclass
class HTMLFormField:
    name: str
    type: str = "text"
    value: str = ""


@dataclass
class HTMLForm:
    action: str = ""
    method: str = "GET"
    fields: list[HTMLFormField] = field(default_factory=list)


def _attrs(text: str) -> dict[str, str]:
    attrs: dict[str, str] = {}
    for match in _ATTR_RE.finditer(text or ""):
        name = match.group(1).lower()
        value = next((g for g in match.groups()[1:] if g is not None), "")
        attrs[name] = unescape(value)
    return attrs


def _input_field(attrs: dict[str, str]) -> HTMLFormField | None:
    name = (attrs.get("name") or "").strip()
    if not name:
        return None
    field_type = (attrs.get("type") or "text").strip().lower()
    if field_type in ("checkbox", "radio") and "checked" not in attrs:
        return None
    if field_type in ("reset", "image"):
        return None
    value = attrs.get("value", "")
    if field_type in ("submit", "button") and "value" not in attrs:
        value = ""
    return HTMLFormField(name=name, type=field_type, value=value)


def _select_field(attrs: dict[str, str], content: str) -> HTMLFormField | None:
    name = (attrs.get("name") or "").strip()
    if not name:
        return None
    options = list(_OPTION_RE.finditer(content or ""))
    if not options:
        return HTMLFormField(name=name, type="select", value=attrs.get("value", ""))
    chosen = None
    for option in options:
        opt_attrs = _attrs(option.group(1))
        if "selected" in opt_attrs:
            chosen = opt_attrs
            break
    if chosen is None:
        chosen = _attrs(options[0].group(1))
    value = chosen.get("value")
    if value is None:
        value = unescape(re.sub(r"<[^>]+>", "", options[0].group(2))).strip()
    return HTMLFormField(name=name, type="select", value=value)


def _form_fields(content: str) -> list[HTMLFormField]:
    fields: list[HTMLFormField] = []
    for match in _INPUT_RE.finditer(content or ""):
        field = _input_field(_attrs(match.group(1)))
        if field is not None:
            fields.append(field)
    for match in _BUTTON_RE.finditer(content or ""):
        attrs = _attrs(match.group(1))
        field = _input_field({**attrs, "type": attrs.get("type") or "submit"})
        if field is not None:
            fields.append(field)
    for match in _SELECT_RE.finditer(content or ""):
        field = _select_field(_attrs(match.group(1)), match.group(2))
        if field is not None:
            fields.append(field)
    for match in _TEXTAREA_RE.finditer(content or ""):
        attrs = _attrs(match.group(1))
        name = (attrs.get("name") or "").strip()
        if name:
            value = unescape(re.sub(r"<[^>]+>", "", match.group(2) or "")).strip()
            fields.append(HTMLFormField(name=name, type="textarea", value=value))
    return fields


def parse_html_forms(html: str, page_url: str = "") -> list[HTMLForm]:
    """Return forms found in *html* with absolute action URLs when possible."""
    forms: list[HTMLForm] = []
    for match in _FORM_RE.finditer(html or ""):
        attrs = _attrs(match.group(1))
        action = (attrs.get("action") or "").strip()
        resolved = urljoin(page_url, action) if action else page_url
        method = (attrs.get("method") or "get").strip().upper() or "GET"
        forms.append(HTMLForm(action=resolved, method=method, fields=_form_fields(match.group(2))))
    return forms


def find_login_form(forms: list[HTMLForm]) -> HTMLForm | None:
    """Pick the form containing a password field (or username-like field)."""
    password_names = {"password", "pass", "pwd", "passwd", "user_password"}
    for form in forms:
        for form_field in form.fields:
            if form_field.type == "password" or form_field.name.lower() in password_names:
                return form
    return None


__all__ = ["HTMLForm", "HTMLFormField", "find_login_form", "parse_html_forms"]
