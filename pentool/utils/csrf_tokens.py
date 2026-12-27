"""Generic helpers for HTML form hidden fields and session/CSRF refresh.

Used by the scanner engine to keep hidden anti-CSRF tokens fresh before a
form-urlencoded POST and to recognise login-page responses so they are never
analysed as findings. No site-specific constants live here.
"""

from __future__ import annotations

import re
from urllib.parse import parse_qsl, quote_plus, unquote_plus, urljoin, urlparse

from pentool.utils.html_forms import parse_html_forms

# Hidden field names that commonly carry a per-session/per-request token.
TOKEN_NAME_RE = re.compile(r"(csrf|token|nonce|authenticity)", re.I)

# Paths that commonly host a login form. Registration paths (/signup) and
# nested app paths (/auth/app) are deliberately not login pages.
LOGIN_PATH_RE = re.compile(
    r"/(?:login|signin|sign-in|log-in|authenticate)(?:\.\w+)?/?(?:\?|$)",
    re.I,
)
_REGISTER_PATH_RE = re.compile(
    r"/(?:signup|sign-up|register|registration)(?:\.\w+)?/?(?:\?|$)",
    re.I,
)

_PASSWORD_INPUT_RE = re.compile(r"<input\b[^>]*type\s*=\s*['\"]?password(?:['\"]|(?=[\s/>]))", re.I)
_PASSWORD_NAME_RE = re.compile(
    r"<input\b[^>]*name\s*=\s*(?:['\"](?:password|pass|pwd|passwd|user_password)['\"]"
    r"|(?:password|pass|pwd|passwd|user_password)(?=[\s/>]))",
    re.I,
)
_TOKEN_ERROR_RE = re.compile(r"(csrf|token|nonce|authenticity)", re.I)


def _body_text(value: object) -> str:
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    if isinstance(value, str):
        return value
    return ""


def _has_password_field(text: str) -> bool:
    if _PASSWORD_INPUT_RE.search(text) or _PASSWORD_NAME_RE.search(text):
        return True
    try:
        forms = parse_html_forms(text, "")
    except Exception:
        forms = []
    for form in forms:
        for field in getattr(form, "fields", []) or []:
            if str(getattr(field, "type", "") or "").lower() == "password":
                return True
            name = str(getattr(field, "name", "") or "").lower()
            if name in ("password", "pass", "pwd", "passwd", "user_password"):
                return True
    return False


def _form_action_paths(text: str, page_url: str) -> list[str]:
    """Return path parts of every form action (empty action resolves to page_url)."""
    try:
        forms = parse_html_forms(text, page_url)
    except Exception:
        forms = []
    paths: list[str] = []
    for form in forms:
        action = str(getattr(form, "action", "") or "")
        try:
            path = urlparse(action).path or ""
        except ValueError:
            path = ""
        if path:
            paths.append(path)
    return paths


def is_login_page(status: int, final_url: str = "", body: object = "") -> bool:
    """True when a response is a login form/page (SPEC §2.3).

    Requires a password field with an exact name/type boundary AND either the
    final URL path or a form action (the current path for an empty action)
    matching ``LOGIN_PATH_RE``. A hidden CSRF token alone does not make an
    authenticated app page with a password field a login page. Registration
    pages, nested ``/auth/app`` paths and inputs like ``passive_scan`` are not
    login pages.
    """
    text = _body_text(body)
    try:
        path = urlparse(str(final_url or "")).path or ""
    except ValueError:
        path = ""
    if path and _REGISTER_PATH_RE.search(path) and not LOGIN_PATH_RE.search(path):
        return False
    if not _has_password_field(text):
        return False
    if path and LOGIN_PATH_RE.search(path):
        return True
    for form_path in _form_action_paths(text, str(final_url or "")):
        if LOGIN_PATH_RE.search(form_path):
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


def _parse_url(url: str):
    try:
        return urlparse(url or "")
    except ValueError:
        return None


def _strip_trailing_slash(path: str) -> str:
    if not path:
        return "/"
    if len(path) > 1 and path.endswith("/"):
        return path.rstrip("/") or "/"
    return path


def _normalize_action(url: str) -> str:
    """Canonical form action key: lowercase scheme/host, no default port/query/trailing slash."""
    parsed = _parse_url(url)
    if parsed is None:
        return (url or "").strip()
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower()
    path = _strip_trailing_slash(parsed.path or "/")
    if not host:
        return path
    try:
        port = parsed.port
    except ValueError:
        port = None
    default_port = 443 if scheme == "https" else 80
    port_part = f":{port}" if port and port != default_port else ""
    return f"{scheme}://{host}{port_part}{path}"


def _action_path(url: str) -> str:
    parsed = _parse_url(url)
    if parsed is None:
        return _strip_trailing_slash((url or "").split("?", 1)[0])
    return _strip_trailing_slash(parsed.path or "/")


def action_key(url: str) -> str:
    """Cache key for a form action (per host and normalized action path)."""
    return _normalize_action(url)


def extract_hidden_fields(html: str, page_url: str, action_url: str = "") -> dict[str, str]:
    """Return hidden input name->value pairs from the form matching *action_url*."""
    try:
        forms = parse_html_forms(html or "", page_url)
    except Exception:
        return {}
    if not forms:
        return {}
    hidden: dict[str, str] = {}
    resolved = []
    for form in forms:
        action = getattr(form, "action", "") or ""
        resolved.append((form, urljoin(page_url, action)))
    if not action_url:
        matched = [form for form, _ in resolved]
    else:
        target = _normalize_action(action_url)
        matched = [form for form, abs_action in resolved if _normalize_action(abs_action) == target]
        if not matched:
            target_path = _action_path(action_url)
            matched = [form for form, abs_action in resolved if _action_path(abs_action) == target_path]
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
    """Replace only the values of same-named hidden fields in a form body.

    Other body segments keep their exact original encoding/order. Returns
    ``(body, changed)``.
    """
    text = _body_text(body)
    if not text or not hidden_fields:
        return text, False
    skip = {str(name).lower() for name in (skip_fields or ())}
    changed = False
    out: list[str] = []
    for segment in text.split("&"):
        if "=" not in segment:
            out.append(segment)
            continue
        raw_name, raw_value = segment.split("=", 1)
        try:
            name = unquote_plus(raw_name)
        except Exception:
            name = raw_name
        if name.lower() in skip or name not in hidden_fields:
            out.append(segment)
            continue
        try:
            old_value = unquote_plus(raw_value)
        except Exception:
            old_value = raw_value
        new_value = str(hidden_fields[name])
        if new_value == old_value:
            out.append(segment)
            continue
        out.append(f"{raw_name}={quote_plus(new_value)}")
        changed = True
    if not changed:
        return text, False
    return "&".join(out), True


def form_refresh_headers(request: object) -> dict[str, str]:
    """Headers for the refresh GET: keep session headers, drop POST body headers."""
    headers = dict(getattr(request, "headers", {}) or {})
    out: dict[str, str] = {}
    for key, value in headers.items():
        if str(key).lower() in ("content-type", "content-length"):
            continue
        out[key] = value
    return out


def apply_hidden_fields(request: object, hidden_fields: dict[str, str], skip_fields=()) -> tuple[object, bool]:
    """Return a copy of *request* with hidden fields refreshed, or the original."""
    body = _body_text(getattr(request, "body", "") or "")
    new_body, changed = update_form_body(body, hidden_fields, skip_fields)
    if not changed:
        return request, False
    from pentool.utils.parser import ParsedRequest

    refreshed = ParsedRequest(
        method=getattr(request, "method", "POST"),
        url=getattr(request, "url", ""),
        headers=dict(getattr(request, "headers", {}) or {}),
        body=new_body,
        skip_extra_headers=bool(getattr(request, "skip_extra_headers", False)),
    )
    return refreshed, True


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
    headers = form_refresh_headers(request)
    get_kwargs: dict = {}
    if getattr(request, "skip_extra_headers", False):
        get_kwargs["skip_extra_headers"] = True
    try:
        try:
            resp = await http_client.get(request.url, headers=headers, **get_kwargs)
        except TypeError:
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
    return apply_hidden_fields(request, hidden, skip_fields)


__all__ = [
    "LOGIN_PATH_RE",
    "TOKEN_NAME_RE",
    "action_key",
    "apply_hidden_fields",
    "extract_hidden_fields",
    "form_refresh_headers",
    "has_token_field",
    "is_form_urlencoded_post",
    "is_login_page",
    "is_token_rejected",
    "refresh_form_post",
    "update_form_body",
]
