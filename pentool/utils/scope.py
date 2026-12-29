"""Scope-matching utility shared by Proxy and Spider (host_in_scope semantics kept)."""

from __future__ import annotations

from pentool.utils.scope_rules import url_authority, url_in_scope  # noqa: F401


def _normalize_host(value: str, strip_port: bool) -> str:
    """Lower-case host for matching; IPv6 brackets removed, port stripped only for host:port.

    A bracketed literal (``[2001:db8::1]`` / ``[2001:db8::1]:8080``) is unwrapped; a
    bare IPv6 literal (more than one colon) keeps all its colons — none of them is a
    port separator. Regular ``host:port`` values have the port removed when
    *strip_port* is true and kept otherwise.
    """
    h = value.strip().lower()
    if not h:
        return ""
    if h.startswith("["):
        end = h.find("]")
        if end != -1:
            host = h[1:end]
            rest = h[end + 1 :]
            if not strip_port and rest.startswith(":"):
                return f"{host}:{rest[1:]}"
            return host
        return h
    if h.count(":") > 1:
        return h
    if strip_port and ":" in h:
        return h.split(":", 1)[0]
    return h


def host_in_scope(host: str, patterns: list[str], strip_port: bool = True) -> bool:
    """True if host matches any pattern (empty patterns = everything in scope). Supports *.wildcard."""
    if not patterns:
        return True
    h = _normalize_host(host, strip_port)
    for pattern in patterns:
        p = _normalize_host(pattern, strip_port)
        if not p:
            continue
        if p.startswith("*."):
            suffix = p[1:]  # ".example.com"
            if h.endswith(suffix) or h == suffix[1:]:
                return True
        elif p == h:
            return True
    return False


def domain_in_scope(netloc: str, base_domain: str, strip_port: bool = True) -> bool:
    """Spider scope check: netloc equals base_domain or is subdomain (wrapper around host_in_scope)."""
    if not netloc:
        return True
    return host_in_scope(netloc, [base_domain, f"*.{base_domain}"], strip_port=strip_port)
