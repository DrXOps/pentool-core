"""Generic helpers for HTML form hidden fields and session/CSRF refresh.

Used by the scanner engine to keep hidden anti-CSRF tokens fresh before a
form-urlencoded POST and to recognise login-page responses so they are never
analysed as findings. No site-specific constants live here.
"""

from __future__ import annotations

import re
from urllib.parse import parse_qsl, urlencode, urljoin, urlparse

from pentool.utils.html_forms import parse_html_forms

# Hidden field names that commonly carry a per-session/per-request token.
TOKEN_NAME_RE = re.compile(r"(csrf|token|nonce|authenticity)", re.I)

# Paths that commonly host a login form.
LOGIN_PATH_RE = re.compile(
    r"/(?:login|signin|sign-in|signup|sign-up|auth|authenticate)(?:\.\w+)?(?:/|$|\?)",
    re.I,
)

_PASSWORD_INPUT_RE = re.compile(r"<input\b[^>]*type\s*=\s*['\"]?password\b", re.I)
_PASSWORD_NAME_RE = re.compile(
    r"<input\b[^>]*name\s*=\s*['\"]?(?:password|pass|pwd|passwd|user_password)['\"]?",
    re.I,
)
_TOKEN_ERROR_RE = re.compile(r"(csrf|token|nonce|authenticity)", re.I)


def _body_text(value: object) -> str:
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    if isinstance(value, str):
        return value
    return ""


def is_login_page(status: int, final_url: str = "", body: object = "") -> bool:
    """True when a response looks like a login page (password input/form)."""
    text = _body_text(body)
    if _PASSWORD_INPUT_RE.search(text) or _PASSWORD_NAME_RE.search(text):
        return True
    try:
        path = urlparse(str(final_url or "")).path or ""
    except ValueError:
        path = ""
    if path and LOGIN_PATH_RE.search(path):
        lower = text.lower()
        if "<form" in lower or not lower.strip():
            return True
    return False


def is_form_urlencoded_post(request: object) -> bool:
    """True when *request* is a form-urlencoded POST with a body."""
    method = str(getattr(request, "method", "") or "").upper()
    if method != "POST":
        return False
    headers = getattr(request, "headers", {}) or {}
    content_type = ""
    for key, value in headers.items():
        if str(key).lower() == "content-type":
            content_type = str(value or "")
            break
    if content_type and "application/x-www-form-urlencoded" not in content_type.lower():
        return False
    body = _body_text(getattr(request, "body", "") or "")
    stripped = body.lstrip()
    if not stripped or stripped.startswith(("{", "[")):
        return False
    return "=" in body


def has_token_field(body: object) -> bool:
    """True when the form body has a field whose name looks like a CSRF token."""
    text = _body_text(body)
    if not text:
        return False
    try:
        pairs = parse_qsl(text, keep_blank_values=True)
    except Exception:
        return False
    return any(TOKEN_NAME_RE.search(name or "") for name, _ in pairs)


def _normalize_action(url: str) -> str:
    try:
        parsed = urlparse(url or "")
    except ValueError:
        return (url or "").strip()
    path = parsed.path or "/"
    return f"{parsed.scheme.lower()}://{parsed.netloc.lower()}{path}?{parsed.query}"


def extract_hidden_fields(html: str, page_url: str, action_url: str = "") -> dict[str, str]:
    """Return hidden input name->value pairs from the form matching *action_url*."""
    try:
        forms = parse_html_forms(html or "", page_url)
    except Exception:
        return {}
    if not forms:
        return {}
    hidden: dict[str, str] = {}
    target = _normalize_action(action_url) if action_url else ""
    matched = []
    for form in forms:
        action = getattr(form, "action", "") or ""
        if not target or _normalize_action(urljoin(page_url, action)) == target:
            matched.append(form)
    if not matched:
        return {}
    for form in matched:
        for field in getattr(form, "fields", []) or []:
            if str(getattr(field, "type", "") or "").lower() != "hidden":
                continue
            name = getattr(field, "name", "") or ""
            if not name:
                continue
            hidden[name] = getattr(field, "value", "") or ""
    return hidden


def update_form_body(body: object, hidden_fields: dict[str, str], skip_fields=()) -> tuple[str, bool]:
    """Replace same-named hidden fields in a form body; return (body, changed)."""
    text = _body_text(body)
    if not text or not hidden_fields:
        return text, False
    try:
        pairs = parse_qsl(text, keep_blank_values=True)
    except Exception:
        return text, False
    if not pairs:
        return text, False
    skip = {str(name).lower() for name in (skip_fields or ())}
    changed = False
    out: list[tuple[str, str]] = []
    for name, value in pairs:
        if name.lower() not in skip and name in hidden_fields:
            new_value = hidden_fields[name]
            if new_value != value:
                changed = True
            out.append((name, new_value))
        else:
            out.append((name, value))
    if not changed:
        return text, False
    return urlencode(out), True


def _header_value(response: object, name: str) -> str:
    headers = getattr(response, "headers", None)
    if not headers:
        return ""
    try:
        items = headers.items() if hasattr(headers, "items") else []
    except Exception:
        items = []
    for key, value in items:
        if str(key).lower() == name.lower():
            if isinstance(value, (list, tuple)):
                return str(value[0]) if value else ""
            return str(value)
    return ""


def is_token_rejected(response: object) -> bool:
    """True when a POST response signals a stale/invalid token or lost session."""
    if response is None:
        return False
    status = int(getattr(response, "status", 0) or 0)
    body = _body_text(getattr(response, "body", "") or "")
    final_url = str(getattr(response, "url", "") or "")
    if is_login_page(status, final_url, body):
        return True
    if status in (301, 302, 303, 307, 308):
        location = _header_value(response, "Location")
        try:
            loc_path = urlparse(location).path or location
        except ValueError:
            loc_path = location
        if loc_path and LOGIN_PATH_RE.search(loc_path):
            return True
    if status in (400, 401, 403, 419, 422):
        if _TOKEN_ERROR_RE.search(body[:4000]):
            return True
        if status == 419:
            return True
    return False


async def refresh_form_post(http_client, request, *, skip_fields=()) -> tuple[object, bool]:
    """Refresh hidden token fields of a form POST via one GET of its action URL.

    Returns ``(request_or_copy, changed)``. When the request is not a
    form-urlencoded POST carrying a token field, or the GET/parse finds no
    matching hidden fields, the original request is returned unchanged.
    """
    if http_client is None or not is_form_urlencoded_post(request):
        return request, False
    body = _body_text(getattr(request, "body", "") or "")
    if not has_token_field(body):
        return request, False
    headers = dict(getattr(request, "headers", {}) or {})
    try:
        resp = await http_client.get(request.url, headers=headers)
    except Exception:
        return request, False
    if resp is None:
        return request, False
    html = _body_text(getattr(resp, "body", "") or "")
    page_url = str(getattr(resp, "url", "") or "") or request.url
    hidden = extract_hidden_fields(html, page_url, action_url=request.url)
    if not hidden:
        return request, False
    new_body, changed = update_form_body(body, hidden, skip_fields)
    if not changed:
        return request, False
    from pentool.utils.parser import ParsedRequest

    refreshed = ParsedRequest(
        method=getattr(request, "method", "POST"),
        url=request.url,
        headers=headers,
        body=new_body,
        skip_extra_headers=bool(getattr(request, "skip_extra_headers", False)),
    )
    return refreshed, True


__all__ = [
    "LOGIN_PATH_RE",
    "TOKEN_NAME_RE",
    "extract_hidden_fields",
    "has_token_field",
    "is_form_urlencoded_post",
    "is_login_page",
    "is_token_rejected",
    "refresh_form_post",
    "update_form_body",
]
