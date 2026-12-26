"""Generic session-login helper for the crawler/scanner.

Supports classic CSRF-protected HTML login forms (DVWA, bWAPP, ...) and
JSON login endpoints (VAmPI-style). The flow is:

  1. GET the login page -> collect all Set-Cookie values and parse the real
     form fields (username/login, password, hidden/CSRF, submit button).
  2. POST credentials with the session cookie jar preserved manually.
  3. GET an index/app page and verify it is not a login page / redirect to
     login. Empty session cookies are rejected: a failed login must never be
     reported as an established session.

Reuses the same HTTPClient stack as the scan engines for a single network stack.
"""

from __future__ import annotations

import json
import re
import time
from typing import Any, Optional
from urllib.parse import quote_plus

from pentool.utils.html_forms import find_login_form, parse_html_forms
from pentool.utils.logging import get_logger

logger = get_logger(__name__)

__all__ = [
    "extract_user_token",
    "extract_phpsessid",
    "build_session_headers",
]

# Session cache: {key: (expiry_ts, headers)} shared process-wide so repeated
# auth (e.g. one login per crawl run) doesn't resubmit creds every request.
_SESSION_CACHE: dict[str, tuple[float, dict[str, str]]] = {}
_CACHE_TTL = 60.0  # sec

_SESSION_COOKIE_NAMES = (
    "PHPSESSID",
    "JSESSIONID",
    "ASP.NET_SessionId",
    "session",
    "sessionid",
    "connect.sid",
    "laravel_session",
    "ci_session",
)
_USERNAME_FIELD_NAMES = ("username", "login", "user", "email", "userid", "user_name", "loginname")
_PASSWORD_FIELD_NAMES = ("password", "pass", "pwd", "passwd", "user_password")


def _cache_key(url: str, username: str) -> str:
    return f"{url}|{username}"


def extract_user_token(html: str) -> Optional[str]:
    """Pull a hidden `user_token` CSRF field out of an HTML login form."""
    m = re.search(
        r"name=[\"']user_token[\"'][^>]*value=[\"']([0-9a-fA-F]{32})[\"']",
        html,
        re.IGNORECASE,
    )
    if m:
        return m.group(1)
    m2 = re.search(
        r"value=[\"']([0-9a-fA-F]{32})[\"'][^>]*name=[\"']user_token[\"']",
        html,
        re.IGNORECASE,
    )
    return m2.group(1) if m2 else None


def _iter_cookie_strings(value: object) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value] if value.strip() else []
    if isinstance(value, (list, tuple, set)):
        out: list[str] = []
        for item in value:
            out.extend(_iter_cookie_strings(item))
        return out
    if isinstance(value, dict):
        out = []
        for item in value.values():
            out.extend(_iter_cookie_strings(item))
        return out
    return [str(value)]


def _cookie_values(set_cookie: object, cookie_name: str) -> list[str]:
    values: list[str] = []
    pattern = re.compile(rf"(?:^|[;,\s]){re.escape(cookie_name)}=([^\s;,]+)", re.IGNORECASE)
    for part in _iter_cookie_strings(set_cookie):
        for match in pattern.finditer(part):
            value = match.group(1).strip().strip('"')
            if value:
                values.append(value)
    return values


def extract_phpsessid(set_cookie: object) -> Optional[str]:
    """Extract the last non-empty `PHPSESSID` from Set-Cookie value(s)."""
    values = _cookie_values(set_cookie, "PHPSESSID")
    return values[-1] if values else None


def _response_set_cookies(response: object) -> list[str]:
    """Return every Set-Cookie header value on a ParsedResponse."""
    cookies: list[str] = []
    direct = getattr(response, "set_cookies", None)
    if direct:
        cookies.extend(_iter_cookie_strings(direct))
    if cookies:
        return cookies
    headers = getattr(response, "headers", None)
    if not headers:
        return []
    try:
        getall = getattr(headers, "getall", None)
        if callable(getall):
            cookies.extend(str(value) for value in getall("Set-Cookie", []))
    except Exception:
        pass
    if cookies:
        return cookies
    try:
        items = headers.items() if hasattr(headers, "items") else []
    except Exception:
        items = []
    for key, value in items:
        if str(key).lower() != "set-cookie":
            continue
        cookies.extend(_iter_cookie_strings(value))
    return cookies


def _get_header(response: object, name: str) -> str:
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


def _session_cookie(response: object, preferred: str = "PHPSESSID") -> tuple[str, str]:
    cookies = _response_set_cookies(response)
    names = [preferred, *[name for name in _SESSION_COOKIE_NAMES if name.lower() != preferred.lower()]]
    for name in names:
        values = _cookie_values(cookies, name)
        if values:
            # Preserve the canonical configured name for the Cookie header.
            return name, values[-1]
    return "", ""


def _looks_like_login_page(body: str) -> bool:
    lower = (body or "").lower()
    if re.search(r"<input\b[^>]*type\s*=\s*['\"]?password(?:['\"]|(?=[\s/>]))", lower):
        return True
    if "<form" in lower and re.search(
        r"<input\b[^>]*name\s*=\s*(?:['\"](?:password|pass|pwd|passwd)['\"]"
        r"|(?:password|pass|pwd|passwd)(?=[\s/>]))",
        lower,
    ):
        return True
    return False


def _format_value(value: object, username: str, password: str) -> str:
    text = str(value)
    return text.replace("{username}", username).replace("{password}", password)


def _field_names_from_form(login_form: Any) -> tuple[str | None, str | None]:
    username_field: str | None = None
    password_field: str | None = None
    if login_form is None:
        return None, None
    for field in login_form.fields:
        name = field.name
        lower = name.lower()
        if password_field is None and (field.type == "password" or lower in _PASSWORD_FIELD_NAMES):
            password_field = name
            break
    for field in login_form.fields:
        if field.name == password_field:
            continue
        if field.name.lower() in _USERNAME_FIELD_NAMES:
            username_field = field.name
            break
    if username_field is None:
        for field in login_form.fields:
            if field.name == password_field:
                continue
            lower = field.name.lower()
            if field.type in ("email", "text") and lower not in _PASSWORD_FIELD_NAMES:
                username_field = field.name
                break
    return username_field, password_field


def _build_login_fields(
    html: str,
    page_url: str,
    username: str,
    password: str,
    login_fields: dict[str, str] | None,
) -> tuple[str, dict[str, str], Any]:
    """Return (post_url, fields, login_form) for the form login flow."""
    forms = parse_html_forms(html, page_url)
    login_form = find_login_form(forms)
    username_field, password_field = _field_names_from_form(login_form)
    fields: dict[str, str] = {}

    if login_form is not None:
        # Preserve hidden/CSRF/submit/select fields so the server accepts the POST.
        for field in login_form.fields:
            lower = field.name.lower()
            if lower in _PASSWORD_FIELD_NAMES or field.type == "password":
                continue
            if login_form is not None and field.name == username_field:
                continue
            if field.type in ("hidden", "submit", "button", "select") or lower in (
                "user_token",
                "csrf_token",
                "csrfmiddlewaretoken",
                "token",
                "form",
                "security_level",
            ):
                fields[field.name] = field.value

    if login_fields:
        for key, value in login_fields.items():
            fields[str(key)] = _format_value(value, username, password)
        if username_field and username_field not in fields:
            fields[username_field] = username
        if password_field and password_field not in fields:
            fields[password_field] = password
        if password_field is None and not any(key.lower() in _PASSWORD_FIELD_NAMES for key in fields):
            fields["password"] = password
        if username_field is None and not any(key.lower() in _USERNAME_FIELD_NAMES for key in fields):
            fields["username"] = username
    elif login_form is not None:
        fields[username_field or "username"] = username
        fields[password_field or "password"] = password
    else:
        # Backward-compatible DVWA shape when the login page has no <form> markup.
        fields = {"username": username, "password": password, "Login": "Login"}

    token = extract_user_token(html)
    if token and "user_token" not in fields:
        fields["user_token"] = token

    post_url = login_form.action if login_form is not None and login_form.action else page_url
    return post_url, fields, login_form


def _json_login_fields(username: str, password: str, login_fields: dict[str, str] | None) -> dict[str, str]:
    if login_fields:
        return {str(k): _format_value(v, username, password) for k, v in login_fields.items()}
    return {"username": username, "password": password}


def _join_url(base: str, path: str) -> str:
    if path.startswith(("http://", "https://")):
        return path
    return base.rstrip("/") + "/" + path.lstrip("/")


def _cookie_header(session_name: str, session_value: str, extra_cookie_fragment: str) -> str:
    parts: list[str] = []
    if session_name and session_value:
        parts.append(f"{session_name}={session_value}")
    if extra_cookie_fragment:
        parts.append(extra_cookie_fragment)
    return "; ".join(parts)


async def build_session_headers(
    *,
    url: str,
    username: str,
    password: str,
    login_path: str = "/login.php",
    app_path: str = "/index.php",
    extra_cookie_fragment: str = "",
    use_cache: bool = True,
    http_client=None,
    login_fields: dict[str, str] | None = None,
    login_type: str = "form",
    json_login: bool = False,
    json_token_field: str = "auth_token",
    session_cookie_name: str = "PHPSESSID",
) -> dict[str, str]:
    """Establish authenticated headers (Cookie or Bearer) or raise RuntimeError.

    Returns ``{"Cookie": "..."}`` for form logins or ``{"Authorization": "Bearer ..."}``
    for JSON logins. An empty session cookie is never returned as success.
    """
    if use_cache:
        ck = _cache_key(url, username)
        hit = _SESSION_CACHE.get(ck)
        if hit and hit[0] > time.monotonic():
            return hit[1]

    owns_client = http_client is None
    if http_client is None:
        from pentool.utils.http_client import HTTPClient

        http_client = HTTPClient(verify_ssl=False)

    try:
        if json_login or str(login_type).lower() == "json":
            final_headers = await _do_json_login(
                http_client,
                url,
                username,
                password,
                login_path,
                login_fields,
                json_token_field,
            )
        else:
            final_headers = await _do_login(
                http_client,
                url,
                username,
                password,
                login_path,
                app_path,
                extra_cookie_fragment,
                login_fields,
                session_cookie_name,
            )
    finally:
        if owns_client:
            try:
                await http_client.close()
            except Exception:
                logger.debug("auth_login: http_client close failed", exc_info=True)

    if use_cache:
        _SESSION_CACHE[_cache_key(url, username)] = (time.monotonic() + _CACHE_TTL, final_headers)
    return final_headers


async def _do_json_login(
    http_client,
    url: str,
    username: str,
    password: str,
    login_path: str,
    login_fields: dict[str, str] | None,
    json_token_field: str,
) -> dict[str, str]:
    login_url = _join_url(url, login_path)
    body = json.dumps(_json_login_fields(username, password, login_fields))
    post_resp = await http_client.send(
        _req(
            "POST",
            login_url,
            body=body,
            headers={"Content-Type": "application/json", "Accept": "application/json"},
        )
    )
    if post_resp.status in (401, 403) or post_resp.status >= 400:
        raise RuntimeError(f"json login {login_url}: status {post_resp.status}")
    try:
        data = json.loads(post_resp.body or "{}")
    except Exception as exc:
        raise RuntimeError(f"json login {login_url}: invalid JSON response") from exc
    if not isinstance(data, dict):
        raise RuntimeError(f"json login {login_url}: unexpected response shape")
    token = data.get(json_token_field)
    if not token:
        for fallback in ("auth_token", "token", "access_token"):
            if data.get(fallback):
                token = data[fallback]
                break
    if not token or not str(token).strip():
        raise RuntimeError(f"json login {login_url}: no token in response")
    return {"Authorization": f"Bearer {token}"}


async def _do_login(
    http_client,
    url: str,
    username: str,
    password: str,
    login_path: str,
    app_path: str,
    extra_cookie_fragment: str,
    login_fields: dict[str, str] | None,
    session_cookie_name: str,
) -> dict[str, str]:
    """Internal form login over a caller-provided http_client."""
    login_url = _join_url(url, login_path)
    index_url = _join_url(url, app_path)

    # 1) GET login -> all Set-Cookie headers + CSRF token / real form fields.
    login_resp = await http_client.send(_req("GET", login_url))
    if login_resp.status not in (200, 301, 302, 303):
        raise RuntimeError(f"login GET {login_url}: status {login_resp.status}")

    session_name, session_value = _session_cookie(login_resp, session_cookie_name)
    cookie_fragment = _cookie_header(session_name, session_value, extra_cookie_fragment)
    post_url, fields, _login_form = _build_login_fields(
        login_resp.body or "", login_url, username, password, login_fields
    )
    body = "&".join(f"{quote_plus(str(k))}={quote_plus(str(v))}" for k, v in fields.items())

    # 2) POST creds + hidden/CSRF fields with the session cookie.
    post_resp = await http_client.send(
        _req(
            "POST",
            post_url,
            cookie_fragment,
            body=body,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
    )
    if post_resp.status in (401, 403):
        raise RuntimeError(f"login POST {post_url}: status {post_resp.status}")
    if post_resp.status in (301, 302, 303, 307, 308):
        loc = _get_header(post_resp, "Location")
        if "login" in loc.lower():
            raise RuntimeError(f"auth failed: redirected to {loc}")

    # Session id may rotate after POST -> re-read it from all Set-Cookie values.
    new_name, new_value = _session_cookie(post_resp, session_cookie_name)
    if new_value:
        session_name, session_value = new_name, new_value
    cookie_fragment = _cookie_header(session_name, session_value, extra_cookie_fragment)

    # 3) Confirm on the app page: not redirected to login and not a login page.
    index_resp = await http_client.send(_req("GET", index_url, cookie_fragment))
    if index_resp.status in (301, 302, 303, 307, 308):
        loc = _get_header(index_resp, "Location")
        if "login" in loc.lower():
            raise RuntimeError(f"auth failed: redirected to {loc}")
    if index_resp.status in (401, 403):
        raise RuntimeError(f"auth failed: status {index_resp.status}")
    if index_resp.status not in (200, 301, 302, 303, 307, 308):
        raise RuntimeError(f"app {index_url}: unexpected status {index_resp.status}")
    if _looks_like_login_page(index_resp.body or ""):
        raise RuntimeError(f"auth failed: login page returned by {index_url}")

    if not session_value:
        raise RuntimeError("login failed: no session cookie in Set-Cookie")
    return {"Cookie": cookie_fragment}


def _req(method: str, url: str, cookie: str = "", body: str = "", headers: dict[str, str] | None = None) -> object:
    from pentool.utils.parser import ParsedRequest

    h: dict[str, str] = dict(headers or {})
    if cookie:
        h["Cookie"] = cookie
    return ParsedRequest(method=method, url=url, headers=h, body=body)
