"""URL filters shared by the crawler and the active scanner.

Authenticated crawls must never request session-destructive endpoints
(``/logout.php``, ``/signout``, ...): doing so invalidates the very Cookie the
active scan later relies on. Auth entry points (``/login.php``, ``/signin``)
are also skipped as crawl links to avoid fabricated ``.../login.php`` 404s.
"""

from __future__ import annotations

import re
from urllib.parse import urlparse

_SESSION_DESTRUCTIVE_SEGMENTS = frozenset(
    {
        "logout",
        "logout.php",
        "logoff",
        "logoff.php",
        "signout",
        "signout.php",
        "sign-out",
        "sign-out.php",
        "log_out",
        "log_out.php",
    }
)
_AUTH_ENTRY_SEGMENTS = frozenset(
    {
        "login",
        "login.php",
        "login.aspx",
        "signin",
        "signin.php",
        "signin.aspx",
        "sign-in",
        "sign-in.php",
        "logon",
        "logon.php",
    }
)
_QUERY_LOGOUT_RE = re.compile(r"(?:^|&)(?:action|do|cmd|op|logout|signout)=(?:logout|signout|logoff)(?:&|$)", re.I)


def _path_segments(url: str) -> list[str]:
    try:
        path = (urlparse(url).path or "").lower().rstrip("/")
    except (TypeError, ValueError):
        return []
    return [segment for segment in path.split("/") if segment]


def is_session_destructive_url(url: str) -> bool:
    """True for logout/signout/logoff URLs (and logout query actions)."""
    if not url:
        return False
    segments = _path_segments(url)
    if any(segment in _SESSION_DESTRUCTIVE_SEGMENTS for segment in segments):
        return True
    try:
        query = (urlparse(url).query or "").lower()
    except (TypeError, ValueError):
        return False
    return bool(query and _QUERY_LOGOUT_RE.search(query))


def is_auth_entry_url(url: str) -> bool:
    """True for login/signin/logon endpoints (not e.g. ``/vulnerabilities/authbypass/``)."""
    if not url:
        return False
    segments = _path_segments(url)
    if not segments:
        return False
    if segments[-1] in _AUTH_ENTRY_SEGMENTS:
        return True
    return any(segment in {"login", "signin", "logon"} for segment in segments)


__all__ = ["is_auth_entry_url", "is_session_destructive_url"]
