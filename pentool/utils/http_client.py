"""Async HTTP client based on aiohttp."""

from __future__ import annotations

import logging
import socket
from typing import Any, Callable
from urllib.parse import urljoin, urlparse

import aiohttp

from pentool.utils.custom_headers import get_headers as _get_custom_headers
from pentool.utils.parser import ParsedRequest, ParsedResponse

logger = logging.getLogger(__name__)

# Callback type: called after each request
RequestCallback = Callable[[ParsedRequest, ParsedResponse], None]


class ScopeDeniedError(Exception):
    """Raised when a redirect hop (or request URL) falls outside the scope.

    The message is prefixed with ``scope_denied:`` so callers (e.g. the MCP
    handler) can surface the host without parsing arbitrary exception text.
    """

    def __init__(self, url: str, host: str = "") -> None:
        self.url = url
        self.host = host or (urlparse(url).hostname or "")
        super().__init__(f"scope_denied: {self.host or url}")

# ── DNS override ───────────────────────────────────────────────────
# Module-level mapping: host -> (real_ip, ttl_expires_at).
# Populated by DiscoveryRunner._discover_real_ip() via set_dns_override().
# Used by HTTPClient._get_session() to bypass CDN when requested.
# Cleared on app restart.
_DNS_OVERRIDE: dict[str, tuple[str, float]] = {}  # host -> (ip, expires_at)


def set_dns_override(host: str, ip: str, ttl: float = 300.0) -> None:
    """Set a DNS override: *host* will resolve to *ip* for all HTTPClient instances.

    Args:
        host: hostname to override (e.g. "example.com").
        ip: IP address to resolve to (e.g. "203.0.113.1").
        ttl: time-to-live in seconds (default 5 minutes).
    """
    import time

    _DNS_OVERRIDE[host.lower().strip()] = (ip, time.monotonic() + ttl)


def clear_dns_override(host: str | None = None) -> None:
    """Clear DNS override(s). Pass ``host`` to clear one, or None to clear all."""
    if host:
        _DNS_OVERRIDE.pop(host.lower().strip(), None)
    else:
        _DNS_OVERRIDE.clear()


def get_dns_overrides() -> dict[str, str]:
    """Return current active DNS overrides (host -> ip), cleaning expired ones."""
    import time

    now = time.monotonic()
    expired = [h for h, (_, exp) in _DNS_OVERRIDE.items() if now > exp]
    for h in expired:
        del _DNS_OVERRIDE[h]
    return {h: ip for h, (ip, _) in _DNS_OVERRIDE.items()}


class CookieJar:
    """Host:port-scoped cookie jar fed only by ``ParsedResponse.set_cookies``.

    Each host:port keeps an ordered ``name -> value`` mapping; a repeated name
    overwrites the previous value. Domain attributes beyond the request host
    are intentionally ignored (strict host:port scope).
    """

    def __init__(self) -> None:
        self._by_scope: dict[str, dict[str, str]] = {}

    @staticmethod
    def _scope(url: str) -> str:
        try:
            parsed = urlparse(url or "")
        except ValueError:
            return ""
        host = (parsed.hostname or "").lower()
        if not host:
            return ""
        try:
            port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
        except ValueError:
            # Malformed/out-of-range port: fall back to the scheme default
            # instead of raising from urlparse.port.
            port = 443 if parsed.scheme.lower() == "https" else 80
        return f"{host}:{port}"

    @staticmethod
    def _parse_set_cookie(raw: object) -> tuple[str, str] | None:
        if not isinstance(raw, str):
            return None
        head = raw.split(";", 1)[0].strip()
        if "=" not in head:
            return None
        name, _, value = head.partition("=")
        name = name.strip()
        if not name:
            return None
        return name, value.strip()

    def update_from_response(self, url: str, set_cookies: object) -> None:
        scope = self._scope(url)
        if not scope:
            return
        if isinstance(set_cookies, str):
            values: list[object] = [set_cookies]
        elif isinstance(set_cookies, (list, tuple, set)):
            values = list(set_cookies)
        else:
            values = []
        if not values:
            return
        jar = self._by_scope.setdefault(scope, {})
        for raw in values:
            parsed = self._parse_set_cookie(raw)
            if parsed is not None:
                jar[parsed[0]] = parsed[1]

    def cookies_for(self, url: str) -> dict[str, str]:
        return dict(self._by_scope.get(self._scope(url), {}))

    def has_cookies(self, url: str) -> bool:
        return bool(self._by_scope.get(self._scope(url)))

    def merge_cookie_header(self, url: str, explicit_header: str) -> str:
        """Merge jar cookies with an explicit Cookie header (explicit wins by name)."""
        merged = self.cookies_for(url)
        for part in (explicit_header or "").split(";"):
            part = part.strip()
            if "=" not in part:
                continue
            name, _, value = part.partition("=")
            name = name.strip()
            if name:
                merged[name] = value.strip()
        return "; ".join(f"{name}={value}" for name, value in merged.items())


class _OverrideResolver:
    """aiohttp resolver that checks _DNS_OVERRIDE before default resolution.

    When a host is in the override table, returns its IP directly.
    Otherwise falls through to the default aiohttp resolver (which uses the OS DNS).
    """

    def __init__(self) -> None:
        self._default = aiohttp.AsyncResolver()

    async def resolve(self, host: str, port: int = 0, family: int = 0) -> list[dict]:
        import time as _time_mod

        now = _time_mod.monotonic()
        host_lower = host.lower().strip()
        if host_lower in _DNS_OVERRIDE:
            ip, expires = _DNS_OVERRIDE[host_lower]
            if now < expires:
                logger.debug("_OverrideResolver: %s -> %s (override)", host, ip)
                return [
                    {
                        "hostname": host,
                        "host": ip,
                        "port": port,
                        "family": socket.AF_INET,
                        "proto": 6,
                        "flags": socket.AI_NUMERICHOST,
                    }
                ]
            # Expired — remove
            del _DNS_OVERRIDE[host_lower]
        return await self._default.resolve(host, port, family)

    async def close(self) -> None:
        await self._default.close()


def _extract_set_cookies(headers: object) -> list[str]:
    """Return every Set-Cookie header value from a headers mapping (never collapse)."""
    if not headers:
        return []
    values: list[str] = []
    try:
        getall = getattr(headers, "getall", None)
        if callable(getall):
            try:
                values = [str(value) for value in getall("Set-Cookie", [])]
            except TypeError:
                values = [str(value) for value in getall("Set-Cookie")]
    except Exception:
        logger.debug("HTTPClient: could not read Set-Cookie via getall", exc_info=True)
        values = []
    if values:
        return values
    try:
        items = headers.items() if hasattr(headers, "items") else []
    except Exception:
        items = []
    for key, value in items:
        if str(key).lower() != "set-cookie":
            continue
        if isinstance(value, (list, tuple)):
            values.extend(str(item) for item in value)
        else:
            values.append(str(value))
    return values


class HTTPClient:
    """Async HTTP client for sending intercepted requests.

    Supports proxies, timeouts, redirects, and a logging callback.
    """

    def __init__(
        self,
        proxy_url: str | None = None,
        timeout: float = 30.0,
        follow_redirects: bool = True,
        verify_ssl: bool = False,
        on_request_sent: RequestCallback | None = None,
        extra_headers: dict | None = None,
        scope_checker: Callable[[str], bool] | None = None,
    ) -> None:
        self._proxy_url = proxy_url
        self._timeout = aiohttp.ClientTimeout(total=timeout)
        self._follow_redirects = follow_redirects
        self._verify_ssl = verify_ssl
        self._on_request_sent = on_request_sent
        # Optional scope guard: when set and redirects are followed, every
        # redirect hop is validated BEFORE it is requested (manual hop loop).
        # None keeps the legacy single-request aiohttp redirect behaviour.
        self._scope_checker = scope_checker
        # Caller-supplied headers (auth/session and similar). The active project's
        # custom request header is not stored here: it is merged in send(), so a
        # client created before the project switch (or before Save) still sends
        # the current header without being rebuilt.
        self._extra_headers = extra_headers or {}
        self._cookie_jar = CookieJar()
        self._session: aiohttp.ClientSession | None = None
        self._dns_override_enabled: bool = False  # set True to use _OverrideResolver
        #: Whether the current session was built with `_OverrideResolver`.
        self._session_uses_override: bool = False

    def _wants_dns_override(self) -> bool:
        """True when this client should resolve through the override table.

        The override table itself is the switch: Recon registers real IPs with
        `set_dns_override()` and its "DNS bypass" button clears them, so a
        client created before the registration (or still open from an earlier
        request) must pick the resolver up. `enable_dns_override()` stays for
        callers that want the behaviour without any entry registered.
        """
        return bool(self._dns_override_enabled or get_dns_overrides())

    async def _get_session(self) -> aiohttp.ClientSession:
        want_override = self._wants_dns_override()
        if self._session is not None and (self._session.closed or self._session_uses_override != want_override):
            if not self._session.closed:
                await self._session.close()
            self._session = None
        if self._session is None:
            if want_override:
                resolver = _OverrideResolver()
                connector = aiohttp.TCPConnector(ssl=self._verify_ssl, resolver=resolver)
            else:
                connector = aiohttp.TCPConnector(ssl=self._verify_ssl)
            self._session = aiohttp.ClientSession(
                connector=connector,
                timeout=self._timeout,
                cookie_jar=aiohttp.DummyCookieJar(),
            )
            self._session_uses_override = want_override
        return self._session

    async def send(self, request: ParsedRequest) -> ParsedResponse:
        # Scope is enforced for the requested URL on every send(), including
        # follow_redirects=False: a scope checker must fail closed before any
        # request (or session) is issued.
        if self._scope_checker is not None and not self._scope_checker(request.url):
            raise ScopeDeniedError(request.url)

        session = await self._get_session()

        # Strip hop-by-hop headers + replace Accept-Encoding to exclude br
        send_headers = {}
        for k, v in request.headers.items():
            if k.lower() in (
                "host",
                "content-length",
                "transfer-encoding",
                "connection",
                "keep-alive",
                "proxy-connection",
            ):
                continue
            if k.lower() == "accept-encoding":
                # Remove brotli — aiohttp cannot decode it
                encodings = [e.strip() for e in v.split(",") if e.strip().lower() not in ("br", "zstd")]
                v = ", ".join(encodings) if encodings else "gzip, deflate"
            send_headers[k] = v

        # Inject extra headers (e.g., scan markers passed from scanner layer)
        if self._extra_headers and not getattr(request, "skip_extra_headers", False):
            send_headers.update(self._extra_headers)
        # The open project's custom header goes on every request, overriding a
        # same-named header from the request or from extra_headers. An explicit
        # extra_headers dict used to suppress it in the constructor; the merge
        # now happens at send time so auth headers and the custom header cannot
        # exclude each other.
        custom_headers = _get_custom_headers()
        if custom_headers:
            send_headers.update(custom_headers)

        # Body-bearing POSTs default to the same form Content-Type as post().
        # Requests that carry their own Content-Type (JSON, multipart, ...) win.
        if (
            str(request.method or "").upper() == "POST"
            and request.body
            and not any(str(key).lower() == "content-type" for key in send_headers)
        ):
            send_headers["Content-Type"] = "application/x-www-form-urlencoded"

        # Keep the caller's headers before the session-cookie merge: the manual
        # redirect loop re-merges the live jar for each hop URL and must not
        # carry a previously merged Cookie value as an explicit header.
        pre_jar_headers = dict(send_headers)

        # Attach session cookies from the host-scoped jar. Explicit Cookie
        # headers (request/extra/custom) win by name; jar cookies fill the rest.
        # Requests with skip_extra_headers=True are auth-stripped probes (e.g.
        # broken_auth): the jar must not re-introduce the session cookie.
        if not getattr(request, "skip_extra_headers", False):
            cookie_key = next((k for k in send_headers if str(k).lower() == "cookie"), None)
            explicit_cookie = str(send_headers.get(cookie_key, "")) if cookie_key else ""
            merged_cookie = self._cookie_jar.merge_cookie_header(request.url, explicit_cookie)
            if merged_cookie:
                if cookie_key:
                    send_headers[cookie_key] = merged_cookie
                else:
                    send_headers["Cookie"] = merged_cookie

        body_data = request.body.encode("utf-8") if request.body else None

        # Scope-guarded redirects: follow hop by hop, validating each URL
        # against the scope checker BEFORE issuing the next request. When no
        # checker is supplied (or redirects are disabled), keep the legacy
        # single-request aiohttp path unchanged.
        if self._scope_checker is not None and self._follow_redirects:
            return await self._send_scope_checked_redirects(session, request, pre_jar_headers, body_data)

        kwargs: dict = {
            "headers": send_headers,
            "allow_redirects": self._follow_redirects,
            "data": body_data,
        }
        if self._proxy_url:
            kwargs["proxy"] = self._proxy_url

        async with session.request(request.method, request.url, **kwargs) as resp:
            # Read raw bytes — aiohttp decodes gzip/deflate automatically via read()
            resp_body_bytes: bytes = await resp.read()

            # Decode for storage in ParsedResponse (for TUI/reports)
            try:
                resp_body = resp_body_bytes.decode(resp.charset or "utf-8", errors="replace")
            except (LookupError, TypeError):
                resp_body = resp_body_bytes.decode("utf-8", errors="replace")

            resp_headers = dict(resp.headers)
            final_cookies = _extract_set_cookies(resp.headers)
            history: list[object] = []
            try:
                raw_history = getattr(resp, "history", None)
                if isinstance(raw_history, (list, tuple)):
                    history = list(raw_history)
            except Exception:
                history = []
            final_url = ""
            try:
                raw_url = resp.url
                if isinstance(raw_url, str):
                    final_url = raw_url
                elif isinstance(getattr(raw_url, "scheme", None), str) and raw_url.scheme:
                    final_url = str(raw_url)
            except Exception:
                final_url = ""
            # Cookies set on intermediate redirects are still part of the
            # session (aiohttp follows redirects internally, so only
            # resp.history exposes the 3xx Set-Cookie headers).
            history_cookies: list[str] = []
            for hop in history:
                try:
                    hop_cookies = _extract_set_cookies(getattr(hop, "headers", None))
                    if not hop_cookies:
                        continue
                    history_cookies.extend(hop_cookies)
                    hop_url = str(getattr(hop, "url", "") or "") or request.url
                    self._cookie_jar.update_from_response(hop_url, hop_cookies)
                except Exception:
                    logger.debug("HTTPClient: could not read redirect Set-Cookie", exc_info=True)
            set_cookies = history_cookies + final_cookies
            parsed_resp = ParsedResponse(
                status=resp.status,
                reason=resp.reason or "",
                headers=resp_headers,
                body=resp_body,
                _raw_body=resp_body_bytes,
                set_cookies=set_cookies,
                url=final_url,
            )

        # Keep the host-scoped jar in sync with every Set-Cookie value.
        self._cookie_jar.update_from_response(final_url or request.url, final_cookies)

        if self._on_request_sent:
            self._on_request_sent(request, parsed_resp)

        return parsed_resp

    _REDIRECT_STATUSES = (301, 302, 303, 307, 308)
    _MAX_REDIRECTS = 10
    _CROSS_ORIGIN_STRIP_HEADERS = ("cookie", "authorization", "proxy-authorization")
    _BODY_STRIP_HEADERS = ("content-type", "content-length", "transfer-encoding")

    @staticmethod
    def _origin(url: str) -> tuple[str, str, int | None]:
        """Return the (scheme, host, port) origin used for redirect checks."""
        try:
            parsed = urlparse(url or "")
            scheme = (parsed.scheme or "").lower()
            host = (parsed.hostname or "").lower()
            try:
                port = parsed.port
            except ValueError:
                port = None
            if port is None:
                port = 443 if scheme == "https" else 80
            return scheme, host, port
        except ValueError:
            return "", "", None

    @staticmethod
    def _drop_headers(headers: dict[str, str], names: tuple[str, ...]) -> dict[str, str]:
        """Copy *headers* without any header whose name matches *names* case-insensitively."""
        blocked = {name.lower() for name in names}
        return {key: value for key, value in headers.items() if str(key).lower() not in blocked}

    @staticmethod
    def _header_value(headers: object, name: str) -> str:
        """Case-insensitive header lookup that works for mappings and multidicts."""
        try:
            value = headers.get(name)  # type: ignore[attr-defined]
        except Exception:
            value = None
        if value is not None:
            return str(value)
        try:
            items = headers.items()  # type: ignore[attr-defined]
        except Exception:
            return ""
        for key, val in items:
            if str(key).lower() != name.lower():
                continue
            if isinstance(val, (list, tuple)):
                return str(val[0]) if val else ""
            return str(val)
        return ""

    @staticmethod
    def _response_url(resp: object, fallback: str) -> str:
        try:
            raw_url = getattr(resp, "url", None)
            if isinstance(raw_url, str):
                return raw_url or fallback
            if isinstance(getattr(raw_url, "scheme", None), str) and raw_url.scheme:
                return str(raw_url)
        except Exception:
            pass
        return fallback

    async def _send_scope_checked_redirects(
        self,
        session: aiohttp.ClientSession,
        request: ParsedRequest,
        base_headers: dict[str, str],
        body_data: bytes | None,
    ) -> ParsedResponse:
        """Follow redirects manually, checking scope for every hop URL first.

        ``base_headers`` are the caller's pre-jar headers: on each hop the
        Cookie header is rebuilt from the live jar for that hop's URL, and
        credentials are stripped once the redirect chain leaves the original
        origin (scheme/host/port).
        """
        method = request.method
        url = request.url
        body = body_data
        all_set_cookies: list[str] = []
        redirects = 0
        skip_extra = bool(getattr(request, "skip_extra_headers", False))
        original_origin = self._origin(url)
        stripped_sensitive = False
        strip_body_headers = False
        while True:
            if self._origin(url) != original_origin:
                stripped_sensitive = True

            hop_headers = dict(base_headers)
            if stripped_sensitive:
                hop_headers = self._drop_headers(hop_headers, self._CROSS_ORIGIN_STRIP_HEADERS)
            if strip_body_headers:
                hop_headers = self._drop_headers(hop_headers, self._BODY_STRIP_HEADERS)
            if not skip_extra:
                cookie_key = next((k for k in hop_headers if str(k).lower() == "cookie"), None)
                explicit_cookie = str(hop_headers.get(cookie_key, "")) if cookie_key else ""
                merged_cookie = self._cookie_jar.merge_cookie_header(url, explicit_cookie)
                if merged_cookie:
                    if cookie_key:
                        hop_headers[cookie_key] = merged_cookie
                    else:
                        hop_headers["Cookie"] = merged_cookie

            kwargs: dict = {"headers": hop_headers, "allow_redirects": False, "data": body}
            if self._proxy_url:
                kwargs["proxy"] = self._proxy_url

            async with session.request(method, url, **kwargs) as resp:
                resp_body_bytes: bytes = await resp.read()
                try:
                    resp_body = resp_body_bytes.decode(resp.charset or "utf-8", errors="replace")
                except (LookupError, TypeError):
                    resp_body = resp_body_bytes.decode("utf-8", errors="replace")
                resp_headers = dict(resp.headers)
                hop_cookies = _extract_set_cookies(resp.headers)
                final_url = self._response_url(resp, url)
                if hop_cookies:
                    all_set_cookies.extend(hop_cookies)
                    self._cookie_jar.update_from_response(final_url or url, hop_cookies)
                status = resp.status
                reason = resp.reason or ""
                location = self._header_value(resp.headers, "Location") if status in self._REDIRECT_STATUSES else ""

            if location:
                redirects += 1
                if redirects > self._MAX_REDIRECTS:
                    raise aiohttp.TooManyRedirects(None, ())
                next_url = urljoin(final_url or url, location)
                if status == 303 and method.upper() != "HEAD":
                    method = "GET"
                    body = None
                    strip_body_headers = True
                elif status in (301, 302) and method.upper() == "POST":
                    method = "GET"
                    body = None
                    strip_body_headers = True
                checker = self._scope_checker
                if checker is not None and not checker(next_url):
                    raise ScopeDeniedError(next_url)
                url = next_url
                continue

            parsed_resp = ParsedResponse(
                status=status,
                reason=reason,
                headers=resp_headers,
                body=resp_body,
                _raw_body=resp_body_bytes,
                set_cookies=all_set_cookies,
                url=final_url,
            )
            break

        if self._on_request_sent:
            self._on_request_sent(request, parsed_resp)
        return parsed_resp

    def has_cookies(self, url: str) -> bool:
        """True when the jar holds at least one cookie for *url*'s host:port."""
        return self._cookie_jar.has_cookies(url)

    def reset_cookies(self) -> None:
        """Drop all cookies from the jar (used to isolate one scan's session)."""
        self._cookie_jar = CookieJar()

    async def send_raw(self, raw_request: str) -> ParsedResponse:
        from pentool.utils.parser import parse_http_request

        req = parse_http_request(raw_request)
        return await self.send(req)

    def enable_dns_override(self, enabled: bool = True) -> None:
        """Enable/disable DNS override (CDN bypass) for this client.

        When enabled, hosts in the override table (set via set_dns_override())
        will be resolved to the override IP instead of the real DNS.
        The session is recreated on next request.
        """
        if enabled != self._dns_override_enabled:
            self._dns_override_enabled = enabled
            # The next request rebuilds the session: `_get_session` compares the
            # session's resolver mode with `_wants_dns_override()` and replaces it.
            logger.debug("HTTPClient: DNS override %s", "enabled" if enabled else "disabled")

    async def close(self) -> None:
        if self._session and not self._session.closed:
            await self._session.close()

    async def get(self, url: str, headers: dict | None = None, *, skip_extra_headers: bool = False) -> "ParsedResponse":
        """Convenience method: GET request by URL."""
        req = ParsedRequest(
            method="GET",
            url=url,
            headers=headers or {},
            body="",
            skip_extra_headers=skip_extra_headers,
        )
        return await self.send(req)

    async def post(
        self,
        url: str,
        body: str = "",
        headers: dict | None = None,
        *,
        skip_extra_headers: bool = False,
    ) -> "ParsedResponse":
        """Convenience method: POST request by URL."""
        req = ParsedRequest(
            method="POST",
            url=url,
            headers=headers or {"Content-Type": "application/x-www-form-urlencoded"},
            body=body,
            skip_extra_headers=skip_extra_headers,
        )
        return await self.send(req)

    async def __aenter__(self) -> "HTTPClient":
        """Context manager support: return self."""
        return self

    async def __aexit__(self, *_: object) -> None:
        """Context manager support: close session on exit."""
        await self.close()


def get_shared_http_client(
    follow_redirects: bool = True,
    extra_headers: dict | None = None,
    cfg: Any | None = None,
) -> "HTTPClient":
    """Build an HTTPClient from Config (new per call, config is single source of truth)."""
    if cfg is None:
        return HTTPClient(
            verify_ssl=True,
            timeout=10,
            follow_redirects=follow_redirects,
            extra_headers=extra_headers,
        )
    return HTTPClient(
        verify_ssl=cfg.verify_ssl,
        timeout=cfg.request_timeout,
        follow_redirects=follow_redirects,
        extra_headers=extra_headers,
    )
