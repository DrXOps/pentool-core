"""ScanService — orchestrates Spider → ScanEngine → EventBus."""

from __future__ import annotations

import asyncio
import contextlib
import copy
import sqlite3
import threading
from dataclasses import dataclass, field
from typing import Any, Callable
from urllib.parse import urlencode, urlparse, urlunparse

try:
    from pentool.api.scanner_api import Finding, ScannerAPI
except ImportError:  # PRO overlay absent (free/core-only install)
    Finding = Any  # type: ignore[assignment,misc]
    ScannerAPI = Any  # type: ignore[assignment,misc]
from pentool.api.spider_api import SpiderAPI
from pentool.core.event_bus import EventBus
from pentool.core.events import (
    FindingDiscovered,
    ScanFinished,
    ScanProgressEvent,
    ScanStarted,
    SpiderFinished,
    UrlCrawled,
)
from pentool.core.logging import get_logger
from pentool.modules.spider import DEFAULT_MAX_DEPTH, DEFAULT_MAX_PAGES, FormField, SpiderForm
from pentool.services.base_service import BaseService
from pentool.utils.auth_headers import AUTH_HEADER_KEYS, extract_auth_headers
from pentool.utils.html_forms import parse_html_forms
from pentool.utils.lightpanda import is_lightpanda_available
from pentool.utils.parser import ParsedRequest
from pentool.utils.scope import url_in_scope
from pentool.utils.url_filters import is_auth_entry_url, is_session_destructive_url

logger = get_logger(__name__)

SCANNER_PRO_REQUIRED_MSG = (
    "Scanner is a PRO feature and isn't installed. Install pentool-pro or activate a PRO license."
)


def _coerce_bool(value: object) -> bool:
    """Parse booleans honestly (``"false"`` must not become True via bool())."""
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    if isinstance(value, str):
        text = value.strip().lower()
        if text in ("1", "true", "yes", "on"):
            return True
        if text in ("0", "false", "no", "off", ""):
            return False
        return False
    return bool(value)


def _scannable_filters():
    """Return the (is_scannable_url, path_template) pair used for seed filtering."""
    try:
        from pentool.modules.scanner.helpers import is_scannable_url, path_template
    except ImportError:

        def is_scannable_url(u: str) -> bool:
            low = urlparse(u).path.lower()
            return not low.endswith((".png", ".jpg", ".gif", ".svg", ".ico", ".css", ".js", ".pdf", ".zip"))

        def path_template(u: str) -> str:
            return urlparse(u).path

    return is_scannable_url, path_template


_VULN_INSERT_SQL = """
    INSERT INTO vulnerabilities
        (type, name, severity, host, url, parameter, payload,
         evidence, description, cwe, remediation, mitre_attack,
         request_raw, response_raw, false_positive, timestamp,
         scan_tab_uid, scan_session_id,
         ai_confidence, ai_false_positive, ai_narrative, ai_model)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
"""


def _persist_finding_now(db_path: str, finding: Any) -> bool:
    """Persist one finding to the project DB immediately (SCANNER-W11 B2).

    A short-lived sqlite3 connection commits the row while the scan is still
    running, so an interrupted/killed run keeps the findings found so far.
    The row shape matches ``ScanEngine.save_findings``. OAST redaction is
    applied to a shallow copy for storage only: the live Finding stays
    unmutated so its ``finding_key`` is identical in ``on_finding`` and in the
    end-of-run de-dup check. Returns True when the row was written; any error
    is caught so an incremental persistence problem never breaks the scanner
    callback (the end-of-run save retries the finding).
    """
    conn = None
    try:
        if not db_path:
            return False
        storage_finding = copy.copy(finding)
        from pentool.modules.scanner.engine import _redact_finding_oast

        _redact_finding_oast(storage_finding)
        # Write on the loop thread deliberately: the row must be visible before
        # the next scan request (and before SIGTERM stops the run). A short
        # 2s busy timeout bounds the worst-case wait under write-lock
        # contention; on failure the end-of-run save persists the finding.
        conn = sqlite3.connect(db_path, timeout=2.0)
        cur = conn.execute(
            _VULN_INSERT_SQL,
            (
                storage_finding.type,
                storage_finding.name,
                storage_finding.severity,
                urlparse(storage_finding.url).netloc or storage_finding.url,
                storage_finding.url,
                storage_finding.parameter,
                storage_finding.payload,
                storage_finding.evidence,
                storage_finding.description,
                storage_finding.cwe,
                storage_finding.remediation,
                storage_finding.mitre_attack,
                storage_finding.request_raw,
                storage_finding.response_raw,
                1 if storage_finding.false_positive else 0,
                storage_finding.timestamp.isoformat(),
                storage_finding.scan_tab_uid,
                storage_finding.scan_session_id,
                float(storage_finding.ai_confidence or 0.0),
                1 if storage_finding.ai_false_positive else 0,
                storage_finding.ai_narrative or "",
                storage_finding.ai_model or "",
            ),
        )
        row_id = cur.lastrowid
        conn.commit()
        if row_id:
            finding.id = str(row_id)
        return True
    except Exception:
        logger.warning("ScanService: incremental finding save failed", exc_info=True)
        if conn is not None:
            with contextlib.suppress(Exception):
                conn.rollback()
        return False
    finally:
        if conn is not None:
            with contextlib.suppress(Exception):
                conn.close()


@dataclass
class ScanConfig:
    targets: list[str]
    seed_requests: list = field(default_factory=list)  # list[ParsedRequest]
    check_names: list[str] | None = None
    threads: int = 10
    delay_sec: float = 0.0
    max_rps: float = 0.0
    max_depth: int = DEFAULT_MAX_DEPTH
    max_pages: int = DEFAULT_MAX_PAGES
    db_path: str = ""
    resume: bool = False
    resume_targets: list[str] = field(default_factory=list)
    on_request_sent: Callable | None = None
    scan_tab_uid: str = ""
    scan_session_id: str = ""
    auto_login: bool = False
    login: tuple[str, str] | None = None  # (username, password)
    login_type: str = "form"  # "form" | "json"
    login_path: str = "/login.php"
    app_path: str = "/index.php"
    login_fields: dict[str, str] | None = None
    json_token_field: str = "auth_token"
    max_requests: int = 200000
    max_requests_per_target: int = 100000
    max_requests_per_check: int = 30000
    # Phase-1 ML integration hooks (0.7.1 release defaults; explicit off still supported).
    early_stop_cap: int = 12  # 0 = off; >0 max attempts per (request-point × check) without a hit
    payload_order: bool | str = "prior"  # "prior" or False/"off" (PRO also accepts True/False)
    ml_triage_mode: str = "enforce"  # "off" | "advisory" | "enforce"
    stats_path: str = ""  # non-empty: PRO writes per-task JSON stats here
    scan_stats_path: str = ""  # core alias for stats_path (same effective path)
    dedup_tasks: bool = True  # Phase-2 template task dedup; False = dry-run/off
    hybrid_js: bool = False
    on_total_estimate: Callable[[int], None] | None = None
    reuse_sitemap: bool = True


class ScanService(BaseService):
    def __init__(
        self,
        scanner_api: ScannerAPI | None,
        spider_api: SpiderAPI,
        event_bus: EventBus | None = None,
        tui_loop: asyncio.AbstractEventLoop | None = None,
        on_log: Callable[[str], None] | None = None,
    ) -> None:
        super().__init__(event_bus=event_bus, tui_loop=tui_loop, on_log=on_log)
        self._scanner = scanner_api
        self._spider = spider_api
        self._stop_lock = threading.Lock()
        self._stop_requested = False
        self._stop_consumed = False
        self._auth_headers: dict = {}
        self._scope_rules: list[str] = []
        self._scope_skipped = 0
        # Endpoint-derived seeds collected during crawl (method/body/headers kept).
        self._endpoint_seed_requests: list = []
        # URLs of explicit endpoint seeds (recorded as targets for coverage/resume).
        self._explicit_endpoint_urls: set[str] = set()
        # Last active-scan stats (from ScannerAPI.get_scan_stats() and/or stats_path JSON).
        self.scan_stats: dict = {}
        self.last_scan_stats: dict = {}
        self.scan_stats_path: str = ""
        self.session_verified: bool | None = None
        self.stop_reason: str | None = None
        self._session_verified: bool | None = None
        self._stop_reason: str | None = None
        # Reachability of the explicit targets observed during the last run (B2):
        # "" when every probed target answered (or none was probed),
        # "target_unreachable" when every probed target failed to answer.
        # Per-target probe status: "ok" / "failed" / "skipped" / "unknown".
        self.target_status: str = ""
        self.unreachable_targets: list[str] = []
        self._target_probe: dict[str, str] = {}

    def request_stop(self) -> None:
        with self._stop_lock:
            self._stop_requested = True
            self._stop_consumed = False
        if self._spider is not None:
            self._spider.stop()
        try:
            self._scanner.request_active_stop()
        except Exception:
            logger.debug("ScanService: request_active_stop failed", exc_info=True)

    async def run(self, config: ScanConfig) -> list[Finding]:
        if self._scanner is None:
            raise RuntimeError(SCANNER_PRO_REQUIRED_MSG)
        # A stop already consumed by the previous run must not poison a new,
        # independent scan. A stop requested since then (e.g. scan_stop racing
        # with a queued start) is sticky: keep it and stop this run immediately.
        with self._stop_lock:
            if self._stop_requested and self._stop_consumed:
                self._stop_requested = False
                self._stop_consumed = False
            stop_before_run = self._stop_requested
        self.scan_stats = {}
        self.last_scan_stats = {}
        self.scan_stats_path = ""
        self.session_verified = None
        self.stop_reason = None
        self._session_verified = None
        self._stop_reason = None
        self.target_status = ""
        self.unreachable_targets = []
        self._target_probe = {}
        try:
            if stop_before_run:
                self._log("[yellow]STOP[/yellow] Scan stopped before start.")
                self._emit(ScanFinished(total_findings=0, stopped_early=True, source="scanner"))
                return []
            from pentool.services.custom_header import load_and_apply

            await load_and_apply(config.db_path)
            from pentool.services.host_limit import load_and_apply as load_host_limit

            await load_host_limit(config.db_path)
            self._emit(
                ScanStarted(
                    targets=config.targets,
                    checks=config.check_names or [],
                    source="scanner",
                )
            )

            self._auth_headers = {}
            if config.seed_requests and config.seed_requests[0].headers:
                self._auth_headers = extract_auth_headers(dict(config.seed_requests[0].headers))
            self._auth_headers = self._sanitize_auth_headers(self._auth_headers)

            # Establish the session BEFORE crawl/collection so SpiderAPI and all
            # active probes reuse the authenticated Cookie/Authorization headers.
            if config.auto_login and config.login and not self._auth_headers:
                await self._try_auto_login(config)

            await self._record_sitemap_urls(config, list(config.targets), source="scanner")
            self._scope_rules = await self._prepare_scope(config)
            self._scope_skipped = 0

            all_scan_targets, all_forms = await self._collect_targets(config)
            if self._stop_requested:
                self._log("[yellow]STOP[/yellow] Scan stopped after crawl.")
                self._emit(ScanFinished(total_findings=0, stopped_early=True, source="scanner"))
                return []

            all_scan_targets = self._filter_targets(all_scan_targets, explicit_targets=list(config.targets))
            self._log(
                f"[cyan]CRAWL[/cyan] Total: [bold]{len(all_scan_targets)}[/bold] URLs + "
                f"[bold]{len(all_forms)}[/bold] POST forms to test"
            )
            if self._auth_headers:
                self._log(f"[dim]AUTH[/dim] Reusing {len(self._auth_headers)} auth header(s) in active scan")

            self._emit(ScanProgressEvent(done=0, total=len(all_scan_targets), scanning=True, source="scanner"))

            all_findings = await self._run_active_scan(
                config,
                all_scan_targets,
                self._auth_headers,
                post_forms=all_forms,
            )
            self._finalize_target_status(config)

            self._emit(
                ScanFinished(
                    total_findings=len(all_findings),
                    stopped_early=self._stop_requested,
                    source="scanner",
                    scan_stats=dict(self.scan_stats or {}),
                )
            )
            return all_findings
        finally:
            with self._stop_lock:
                # Keep _stop_requested observable for this finished run, but mark
                # it consumed so the next independent run starts with a clean flag.
                self._stop_consumed = self._stop_requested

    @staticmethod
    def _dedupe_urls(urls: list[str]) -> list[str]:
        out: list[str] = []
        seen: set[str] = set()
        for url in urls:
            if not url or url in seen:
                continue
            seen.add(url)
            out.append(url)
        return out

    def _sanitize_auth_headers(self, headers: dict | None) -> dict:
        clean: dict = {}
        for key, value in (headers or {}).items():
            text = str(value).strip() if value is not None else ""
            if not text:
                if str(key).lower() == "cookie":
                    logger.warning("ScanService: ignoring empty Cookie auth header")
                    self._log("[yellow]AUTH[/yellow] ignoring empty Cookie header")
                continue
            clean[str(key)] = text
        return clean

    @staticmethod
    def _has_auth_headers(headers: dict | None) -> bool:
        return any(
            str(key).lower() in AUTH_HEADER_KEYS and str(value).strip() for key, value in (headers or {}).items()
        )

    @staticmethod
    def _inject_auth_headers(request: ParsedRequest, auth_headers: dict | None) -> ParsedRequest:
        if not auth_headers:
            return request
        headers = dict(getattr(request, "headers", {}) or {})
        for key, value in auth_headers.items():
            if not str(value).strip():
                continue
            for existing in [name for name in headers if name.lower() == str(key).lower()]:
                del headers[existing]
            headers[str(key)] = str(value)
        request.headers = headers
        return request

    def _strip_empty_seed_auth_headers(self, request: ParsedRequest) -> None:
        headers = dict(getattr(request, "headers", {}) or {})
        changed = False
        for key in list(headers):
            if key.lower() in AUTH_HEADER_KEYS and not str(headers[key]).strip():
                del headers[key]
                changed = True
                if key.lower() == "cookie":
                    logger.warning("ScanService: ignoring empty Cookie auth header")
                    self._log("[yellow]AUTH[/yellow] ignoring empty Cookie header")
        if changed:
            request.headers = headers

    @staticmethod
    def _merge_forms(existing: list, new: list) -> list:
        out = list(existing or [])
        seen: set[tuple] = set()
        for form in out:
            try:
                fields = getattr(form, "fields", []) or []
                seen.add(
                    (
                        getattr(form, "action", ""),
                        str(getattr(form, "method", "POST")).upper(),
                        tuple((getattr(f, "name", ""), getattr(f, "type", "")) for f in fields),
                    )
                )
            except Exception:
                continue
        for form in new or []:
            try:
                action = getattr(form, "action", "") or ""
                fields = getattr(form, "fields", []) or []
                method = str(getattr(form, "method", "POST")).upper()
                if not action or not fields or method != "POST":
                    continue
                key = (
                    action,
                    method,
                    tuple((getattr(f, "name", ""), getattr(f, "type", "")) for f in fields),
                )
            except Exception:
                continue
            if key in seen:
                continue
            seen.add(key)
            out.append(form)
        return out

    @staticmethod
    def _is_useful_endpoint(url: str, *, allow_relative: bool = False) -> bool:
        if not url or "{" in url or "}" in url:
            return False
        try:
            parsed = urlparse(url)
        except Exception:
            return False
        if parsed.scheme in ("http", "https"):
            if not parsed.netloc:
                return False
            if (parsed.path or "").startswith("//"):
                return False
            return not (is_session_destructive_url(url) or is_auth_entry_url(url))
        if allow_relative and url.startswith("/"):
            return not (url.startswith("//") or is_session_destructive_url(url))
        return False

    @staticmethod
    def _is_login_form(action: str, fields: list) -> bool:
        """True for login/auth forms that must not become active POST seeds."""
        if not action or is_session_destructive_url(action) or is_auth_entry_url(action):
            return True
        for form_field in fields or []:
            try:
                if str(getattr(form_field, "type", "")).lower() == "password":
                    return True
            except Exception:
                continue
        return False

    async def _extract_forms_from_targets(
        self, config: ScanConfig, urls: list[str], auth_headers: dict | None, http_client=None
    ) -> list:
        """Fetch target responses and turn their POST HTML forms into SpiderForm seeds."""
        if http_client is None or not urls:
            return []
        from pentool.modules.spider import FormField, SpiderForm
        from pentool.utils.parser import ParsedRequest

        forms: list = []
        seen_urls: set[str] = set()
        for url in urls:
            if not url or url in seen_urls or not url.startswith(("http://", "https://")):
                continue
            seen_urls.add(url)
            if is_session_destructive_url(url) or is_auth_entry_url(url):
                self._target_probe[url] = "skipped"
                continue
            if not self._is_useful_endpoint(url):
                self._target_probe[url] = "skipped"
                continue
            probed = False
            try:
                req = ParsedRequest(method="GET", url=url, headers=dict(auth_headers or {}), body="")
                probed = True
                resp = await http_client.send(req)
                self._target_probe[url] = "ok" if int(getattr(resp, "status", 0) or 0) > 0 else "failed"
                body = getattr(resp, "body", "") or ""
                if not body or "<form" not in body.lower():
                    continue
                # Resolve relative form actions against the final URL (after
                # redirects), not the requested URL. If the response landed on
                # a login/logout page, its form is not a target form and
                # resolving "login.php" against /vulnerabilities/<x>/ would
                # fabricate /vulnerabilities/<x>/login.php 404s.
                final_url = getattr(resp, "url", "") or url
                if is_session_destructive_url(final_url) or is_auth_entry_url(final_url):
                    continue
                for html_form in parse_html_forms(body, final_url):
                    if html_form.method != "POST":
                        continue
                    action = html_form.action or url
                    if not self._is_useful_endpoint(action):
                        continue
                    if not url_in_scope(action, self._scope_rules):
                        self._scope_skipped += 1
                        continue
                    fields = [
                        FormField(name=f.name, type=f.type or "text", value=f.value or "")
                        for f in html_form.fields
                        if f.name
                    ]
                    if not fields or self._is_login_form(action, fields):
                        continue
                    if self._is_risky_form_action(action):
                        continue
                    forms.append(SpiderForm(action=action, method="POST", fields=fields))
            except Exception as exc:
                # Only a failure before the response was observed counts as a
                # failed probe; a post-response error (e.g. a malformed form
                # action) must not downgrade a reachable target.
                self._target_probe.setdefault(url, "failed" if probed else "unknown")
                logger.debug("ScanService: form extraction skipped for %s: %s", url, exc)
        return self._merge_forms([], forms)

    def _finalize_target_status(self, config: ScanConfig) -> None:
        """Derive the explicit target status of the run (B2).

        Per-target probe status is ``ok`` / ``failed`` / ``skipped`` /
        ``unknown``. ``target_unreachable`` is set only when every explicit
        target was actually probed and every probe failed; skipped or never
        probed targets do not count as failed (and a skipped-only target list
        is not reported as unreachable).
        """
        targets = self._dedupe_urls([str(u) for u in (getattr(config, "targets", None) or []) if u])
        if not targets:
            self.target_status = ""
            self.unreachable_targets = []
            return
        statuses = [self._target_probe.get(u, "unknown") for u in targets]
        probed = [s for s in statuses if s in ("ok", "failed")]
        failed = [u for u in targets if self._target_probe.get(u, "unknown") == "failed"]
        if probed and all(s == "failed" for s in statuses):
            self.target_status = "target_unreachable"
            self.unreachable_targets = failed
        else:
            self.target_status = ""
            self.unreachable_targets = []

    async def _collect_targets(self, config: ScanConfig) -> tuple[list[str], list]:
        all_scan_targets: list[str] = []
        all_forms: list = []
        self._endpoint_seed_requests = []
        self._explicit_endpoint_urls = set()
        if not self._scope_rules:
            self._scope_rules = list({(urlparse(u).netloc or "").lower() for u in config.targets} - {""})
        if self._stop_requested:
            return [], []

        explicit_targets = self._dedupe_urls(list(config.targets or []))
        if config.resume and config.resume_targets:
            all_scan_targets = self._dedupe_urls(list(config.resume_targets))
            self._log(
                f"[yellow]RESUME[/yellow] Skipping crawl — using {len(all_scan_targets)} previously discovered URLs"
            )
        else:
            explicit_set = set(explicit_targets)

            def add_target(url: str) -> None:
                if not url or url in all_scan_targets:
                    return
                # Avoid query-less duplicates of explicit query targets (SiteMap
                # stores both the path and each ?query variant for a node).
                if url not in explicit_set and not urlparse(url).query:
                    parsed = urlparse(url)
                    for explicit in explicit_targets:
                        pe = urlparse(explicit)
                        if (
                            pe.query
                            and pe.scheme == parsed.scheme
                            and pe.netloc.lower() == parsed.netloc.lower()
                            and pe.path == parsed.path
                        ):
                            return
                all_scan_targets.append(url)

            for target in explicit_targets:
                if not url_in_scope(target, self._scope_rules):
                    self._scope_skipped += 1
                    continue
                add_target(target)

            for base_url in config.targets:
                if self._stop_requested:
                    break
                force_fresh_crawl = False
                if getattr(config, "reuse_sitemap", True):
                    reused, reused_forms = await self._sitemap_targets_for(config, base_url)
                    if any(urlparse(url).path not in ("", "/") for url in reused):
                        trusted, reason = await self._sitemap_reuse_decision(config, base_url, reused, reused_forms)
                        if trusted:
                            self._log(
                                f"[dim]SiteMap: reusing {len(reused)} URL(s), {len(reused_forms)} POST form(s) "
                                f"for {base_url} (reason: {reason})[/dim]"
                            )
                            self._send_reused_to_target(base_url, reused)
                            for url in reused:
                                if not url_in_scope(url, self._scope_rules):
                                    self._scope_skipped += 1
                                    continue
                                add_target(url)
                            for form in reused_forms:
                                if not url_in_scope(form.action, self._scope_rules):
                                    self._scope_skipped += 1
                                    continue
                            all_forms = self._merge_forms(all_forms, reused_forms)
                            continue
                        # W6 B3: a spider-only SiteMap without POST forms is a
                        # stale/partial URL list, not evidence of a completed
                        # crawl. Do not cut the rescanned project down to it,
                        # and do not let a warm in-memory/DB crawl cache serve
                        # the same stale crawl: force a genuine fresh crawl.
                        force_fresh_crawl = True
                        self._log(
                            f"[dim]SiteMap: {len(reused)} URL(s), {len(reused_forms)} POST form(s) "
                            f"for {base_url} without crawl evidence ({reason}); running fresh crawl[/dim]"
                        )
                if force_fresh_crawl:
                    self._log(
                        f"[dim]Spider: ignoring cached crawl for {base_url} — SiteMap reuse rejected; "
                        f"forcing fresh crawl (use_cache=False)[/dim]"
                    )
                else:
                    cached = SpiderAPI.get_cached_result(base_url)
                    if cached is not None and cached.pages:
                        self._log(
                            f"[dim]Spider: using cached crawl from Target "
                            f"({len(cached.pages)} pages, {len(cached.forms)} forms)[/dim]"
                        )
                        self._append_result_targets(cached, base_url, all_scan_targets, all_forms)
                        continue
                    if SpiderAPI.has_cached_result(base_url):
                        cached_pages = SpiderAPI.get_cached_pages(base_url)
                        self._log(
                            f"[dim]Spider: using cached pages from Target crawl ({len(cached_pages)} pages)[/dim]"
                        )
                        for page_url in cached_pages:
                            if not url_in_scope(page_url, self._scope_rules):
                                self._scope_skipped += 1
                                continue
                            add_target(page_url)
                        continue
                await self._crawl_target(
                    base_url,
                    config,
                    all_scan_targets,
                    all_forms,
                    use_cache=not force_fresh_crawl,
                )

        return all_scan_targets, all_forms

    async def _sitemap_urls_for(self, config: ScanConfig, base_url: str) -> list[str]:
        urls, _forms = await self._sitemap_targets_for(config, base_url)
        return urls

    async def _sitemap_targets_for(self, config: ScanConfig, base_url: str) -> tuple[list[str], list[SpiderForm]]:
        db_path = getattr(config, "db_path", "") or ""
        if not db_path:
            return [], []
        try:
            from pentool.api.target_api import TargetAPI
            from pentool.utils.scope_rules import url_authority

            parsed = urlparse(base_url)
            scheme = parsed.scheme or "https"
            target_authority = url_authority(base_url)
            hostname = (parsed.hostname or "").lower()
            if not hostname:
                return [], []
            api = TargetAPI(db_path=db_path)
            try:
                await api.load()
                tree = api.get_tree()
            finally:
                await api.close()
            urls: list[str] = []
            forms: list[SpiderForm] = []
            seen_actions: set[str] = set()
            for host, nodes in tree.items():
                key = str(host).lower()
                # Reuse only the SiteMap of this exact authority (host:port):
                # paths recorded for another port are a different target/run
                # and must not leak into this scan's seeds (B1).
                try:
                    key_authority = url_authority(f"{scheme}://{key}")
                except ValueError:
                    key_authority = ("", None)
                if key_authority != target_authority:
                    self._scope_skipped += 1
                    continue
                for node in nodes:
                    path = getattr(node, "path", "/") or "/"
                    base = f"{scheme}://{host}{path}"
                    for url in [base] + [f"{base}?{q}" for q in getattr(node, "queries", [])]:
                        if url not in urls:
                            urls.append(url)
                    fields = getattr(node, "form_fields", None) or []
                    if fields and base not in seen_actions:
                        seen_actions.add(base)
                        forms.append(
                            SpiderForm(
                                action=base,
                                method="POST",
                                fields=[
                                    FormField(
                                        name=str(f.get("name") or ""),
                                        type=str(f.get("type") or "text"),
                                        value=str(f.get("value") or ""),
                                    )
                                    for f in fields
                                    if isinstance(f, dict)
                                ],
                            )
                        )
            return urls, forms
        except Exception:
            logger.warning("ScanService: project SiteMap not read for %s", base_url, exc_info=True)
            return [], []

    async def _sitemap_reuse_decision(
        self,
        config: ScanConfig,
        base_url: str,
        reused: list[str],
        reused_forms: list,
    ) -> tuple[bool, str]:
        """Decide whether a project SiteMap may replace the fresh crawl (W6 B3).

        Returns ``(trusted, reason)``. Reuse is trusted only with real
        discovery evidence: POST forms, or every contributing node (the nodes
        whose URLs are in ``reused``) discovered outside the spider
        (Recon/proxy/manual/legacy). Spider-only nodes and internal stamps
        such as ``scanner`` are not crawl evidence: a SiteMap with any
        contributing spider node can be a stale, truncated list from an earlier
        run, so the caller falls through to a genuine fresh crawl.
        """
        if reused_forms:
            return True, "post_forms"
        db_path = getattr(config, "db_path", "") or ""
        if not db_path:
            return True, "no_db_context"
        try:
            from pentool.api.target_api import TargetAPI
            from pentool.utils.scope_rules import url_authority

            parsed = urlparse(base_url)
            scheme = parsed.scheme or "https"
            target_authority = url_authority(base_url)
            hostname = (parsed.hostname or "").lower()
            if not hostname:
                return True, "no_db_context"
            reused_set = set(reused)
            internal_sources = {"scanner"}
            api = TargetAPI(db_path=db_path)
            try:
                await api.load()
                tree = api.get_tree()
            finally:
                await api.close()
            sources: list[str] = []
            for host, nodes in tree.items():
                key = str(host).lower()
                try:
                    key_authority = url_authority(f"{scheme}://{key}")
                except ValueError:
                    key_authority = ("", None)
                if key_authority != target_authority:
                    continue
                for node in nodes:
                    path = getattr(node, "path", "/") or "/"
                    base = f"{scheme}://{host}{path}"
                    node_urls = [base] + [f"{base}?{q}" for q in (getattr(node, "queries", None) or [])]
                    if not any(url in reused_set for url in node_urls):
                        continue
                    source = str(getattr(node, "source", "") or "").strip().lower()
                    if source in internal_sources:
                        continue
                    if source == "spider":
                        return False, "spider_source"
                    sources.append(source)
            if not sources:
                return False, "internal_stamp_only"
            labels = sorted({source or "manual" for source in sources})
            return True, "non_spider_source:" + ",".join(labels)
        except Exception:
            logger.warning("ScanService: project SiteMap reuse check failed for %s", base_url, exc_info=True)
            return False, "sitemap_check_failed"

    def _send_reused_to_target(self, base_url: str, urls: list[str]) -> None:
        for url in urls:
            self._emit(UrlCrawled(url=url, base_target=base_url, source="sitemap"))

    async def _record_sitemap_urls(
        self,
        config: ScanConfig,
        urls: list[str],
        source: str = "spider",
        forms: list | None = None,
        requests: list | None = None,
    ) -> None:
        db_path = getattr(config, "db_path", "") or ""
        if not db_path or (not urls and not forms and not requests):
            return
        try:
            from urllib.parse import urlparse

            from pentool.api.target_api import TargetAPI
            from pentool.utils.parser import ParsedRequest

            api = TargetAPI(db_path=db_path)
            try:
                await api.load()
                explicit_urls: set[str] = set()
                for req in requests or []:
                    req_url = str(getattr(req, "url", "") or "")
                    if not req_url.startswith(("http://", "https://")):
                        continue
                    if not url_in_scope(req_url, self._scope_rules):
                        continue
                    method = str(getattr(req, "method", "GET") or "GET").upper() or "GET"
                    api.add_request(ParsedRequest(method=method, url=req_url), count=False, source=source)
                    explicit_urls.add(req_url)
                    parsed = urlparse(req_url)
                    if parsed.netloc:
                        api.record_metadata(parsed.netloc, parsed.path or "/", crawled=(source == "spider"))
                for url in urls:
                    if not url or not url.startswith(("http://", "https://")):
                        continue
                    if url in explicit_urls:
                        continue
                    api.add_request(ParsedRequest(method="GET", url=url), count=False, source=source)
                    parsed = urlparse(url)
                    host = parsed.netloc
                    if host:
                        api.record_metadata(
                            host,
                            parsed.path or "/",
                            crawled=(source == "spider"),
                        )
                for form in forms or []:
                    action = str(getattr(form, "action", "") or "")
                    fields = getattr(form, "fields", None) or []
                    if (
                        getattr(form, "method", "GET").upper() != "POST"
                        or not action.startswith(("http://", "https://"))
                        or not fields
                    ):
                        continue
                    if not url_in_scope(action, self._scope_rules):
                        continue
                    api.add_request(ParsedRequest(method="POST", url=action), count=False, source=source)
                    parsed = urlparse(action)
                    if parsed.netloc:
                        api.record_metadata(
                            parsed.netloc,
                            parsed.path or "/",
                            form_fields=[
                                {
                                    "name": str(getattr(f, "name", "") or ""),
                                    "type": str(getattr(f, "type", "text") or "text"),
                                    "value": str(getattr(f, "value", "") or ""),
                                }
                                for f in fields
                            ],
                        )
                await api.save()
            finally:
                await api.close()
        except Exception:
            logger.warning("ScanService: crawl results not stored in SiteMap", exc_info=True)

    async def _prepare_scope(self, config: ScanConfig) -> list[str]:
        urls = list(config.targets) + [r.url for r in config.seed_requests or [] if getattr(r, "url", None)]
        fallback = [r for r in dict.fromkeys((urlparse(u).netloc or "").lower() for u in urls) if r]
        db_path = getattr(config, "db_path", "") or ""
        if not db_path:
            logger.warning("ScanService: project scope unavailable — using explicit target scope")
            return fallback
        try:
            from pentool.api.target_api import TargetAPI

            api = TargetAPI(db_path=db_path)
            try:
                await api.load()
                for url in urls:
                    parsed = urlparse(url)
                    host = parsed.netloc or parsed.hostname or ""
                    if not host:
                        continue
                    api.set_in_scope(host, True)
                    self._log(f"[dim]AUTO-SCOPE[/dim] {host}")
                await api.save()
                rules = api.get_scope_rules()
                return rules + [r for r in fallback if r not in rules]
            finally:
                await api.close()
        except Exception:
            logger.warning("ScanService: project scope unavailable — using explicit target scope", exc_info=True)
            return fallback

    _MAX_VARIANTS_PER_TEMPLATE = 5

    def _filter_targets(self, all_scan_targets: list[str], explicit_targets: list[str] | None = None) -> list[str]:
        try:
            from pentool.modules.scanner.helpers import is_scannable_url, path_template
        except ModuleNotFoundError:

            def is_scannable_url(u: str) -> bool:
                low = urlparse(u).path.lower()
                return not low.endswith((".png", ".jpg", ".gif", ".svg", ".ico", ".css", ".js", ".pdf", ".zip"))

            def path_template(u: str) -> str:
                return urlparse(u).path

        explicit = self._dedupe_urls(list(explicit_targets or []))
        explicit_set = set(explicit)
        explicit_query_paths = {
            (urlparse(u).scheme, urlparse(u).netloc.lower(), urlparse(u).path) for u in explicit if urlparse(u).query
        }
        seen_templates: dict[str, int] = {}
        seen_exact: set[str] = set()
        unique: list[str] = []
        skipped_static = 0
        skipped_dedup = 0
        skipped_template = 0
        skipped_scope = 0
        rules = self._scope_rules or list({(urlparse(u).netloc or "").lower() for u in all_scan_targets} - {""})

        for t in all_scan_targets:
            if not url_in_scope(t, rules):
                skipped_scope += 1
                continue
            if not is_scannable_url(t) or is_session_destructive_url(t):
                skipped_static += 1
                continue
            if t in seen_exact:
                skipped_dedup += 1
                continue
            parsed_t = urlparse(t)
            if (
                t not in explicit_set
                and not parsed_t.query
                and (parsed_t.scheme, parsed_t.netloc.lower(), parsed_t.path) in explicit_query_paths
            ):
                # SiteMap synthesizes a bare path alongside ?query variants;
                # scanning both doubles the work for the same endpoints.
                skipped_dedup += 1
                continue
            tmpl = path_template(t)
            count = seen_templates.get(tmpl, 0)
            if t not in explicit_set and count >= self._MAX_VARIANTS_PER_TEMPLATE:
                skipped_template += 1
                continue
            seen_exact.add(t)
            seen_templates[tmpl] = count + 1
            unique.append(t)

        if skipped_static or skipped_dedup or skipped_template:
            self._log(
                f"[dim]FILTER[/dim] Skipped [bold]{skipped_static}[/bold] static, "
                f"[bold]{skipped_dedup + skipped_template}[/bold] duplicate templates (cap "
                f"{self._MAX_VARIANTS_PER_TEMPLATE} variants/template)"
            )
        total_scope = skipped_scope + self._scope_skipped
        if skipped_static or skipped_dedup or skipped_template or total_scope:
            logger.debug(
                "ScanService: skip log — filter: %d static, %d out-of-scope; dedup: %d; template cap: %d",
                skipped_static,
                total_scope,
                skipped_dedup,
                skipped_template,
            )
        if total_scope:
            self._log(f"[dim]SCOPE[/dim] skipped {total_scope} out-of-scope URL(s)")
        return unique

    async def _try_auto_login(self, config: ScanConfig) -> None:
        if not config.targets or not config.login:
            return
        try:
            from pentool.utils.auth_login import build_session_headers

            username, password = config.login
            base = config.targets[0]
            kwargs: dict = {
                "url": base,
                "username": username,
                "password": password,
                "use_cache": True,
            }
            if config.login_type and config.login_type != "form":
                kwargs["login_type"] = config.login_type
            if config.login_path and config.login_path != "/login.php":
                kwargs["login_path"] = config.login_path
            if config.app_path and config.app_path != "/index.php":
                kwargs["app_path"] = config.app_path
            if config.login_fields:
                kwargs["login_fields"] = dict(config.login_fields)
            if config.json_token_field and config.json_token_field != "auth_token":
                kwargs["json_token_field"] = config.json_token_field
            headers = await build_session_headers(**kwargs)
            clean = self._sanitize_auth_headers(headers)
            if not self._has_auth_headers(clean):
                self._auth_headers = {}
                logger.warning("ScanService: auto-login failed: empty session headers")
                self._log("[yellow]AUTH[/yellow] auto-login failed: empty session cookie")
                return
            self._auth_headers = clean
            self._log(f"[dim]AUTH[/dim] auto-login established session for {base} ({len(clean)} header(s))")
        except Exception as exc:
            logger.warning("ScanService: auto-login failed: %s", exc, exc_info=True)
            self._log(f"[yellow]AUTH[/yellow] auto-login failed: {exc}")

    _RISKY_FORM_MARKERS = (
        "/logout",
        "/signout",
        "/delete",
        "/remove",
        "/drop",
        "/purge",
        "/reset",
        "/admin",
        "/truncate",
    )

    @staticmethod
    def _is_risky_form_action(action_url: str) -> bool:
        path = urlparse(action_url).path.lower()
        return any(marker in path for marker in ScanService._RISKY_FORM_MARKERS)

    def _configure_engine(self, config: ScanConfig, http_client) -> None:
        """Push engine runtime limits and Phase-1 ML hooks.

        Optional kwargs are only added when the scanner facade accepts them
        (individually, or via ``**kwargs``), so core stays compatible with
        older PRO overlays while current PRO accepts budget + Phase-1 hooks.
        """
        kwargs: dict = {
            "http_client": http_client,
            "concurrency": config.threads,
            "request_delay": config.delay_sec,
            "max_rps": config.max_rps,
        }
        effective_stats_path = config.scan_stats_path or config.stats_path
        optional_kwargs = {
            "max_requests": config.max_requests,
            "max_requests_per_target": config.max_requests_per_target,
            "max_requests_per_check": config.max_requests_per_check,
            "early_stop_cap": config.early_stop_cap,
            "payload_order": config.payload_order,
            "ml_triage_mode": config.ml_triage_mode,
            "scan_stats_path": effective_stats_path,
            "dedup_tasks": config.dedup_tasks,
        }
        try:
            import inspect

            params = inspect.signature(self._scanner.configure_engine).parameters
            accepts_all = any(p.kind == p.VAR_KEYWORD for p in params.values())
            for key, value in optional_kwargs.items():
                if accepts_all or key in params:
                    kwargs[key] = value
            skipped = [key for key in optional_kwargs if key not in kwargs]
            if skipped:
                logger.debug("ScanService: scanner.configure_engine skipped unsupported kwargs: %s", skipped)
        except (TypeError, ValueError):
            logger.debug("ScanService: scanner.configure_engine signature unavailable; sending base kwargs only")
        self._scanner.configure_engine(**kwargs)

    async def _collect_scan_stats(self, config: ScanConfig) -> dict:
        """Read last-run stats from ScannerAPI.get_scan_stats() and/or stats_path JSON."""
        import inspect
        import json
        from pathlib import Path

        path = config.scan_stats_path or config.stats_path
        self.scan_stats_path = path
        stats: dict = {}
        getter = getattr(self._scanner, "get_scan_stats", None)
        if callable(getter):
            try:
                result = getter()
                if inspect.isawaitable(result):
                    result = await result
                if isinstance(result, dict) and result:
                    stats = dict(result)
            except Exception:
                logger.debug("ScanService: get_scan_stats failed", exc_info=True)
        if not stats and path:
            try:
                stats_file = Path(path)
                if stats_file.is_file():
                    loaded = json.loads(stats_file.read_text(encoding="utf-8"))
                    if isinstance(loaded, dict):
                        stats = loaded
            except Exception:
                logger.debug("ScanService: scan stats file unreadable: %s", path, exc_info=True)
        self.scan_stats = stats
        self.last_scan_stats = stats
        summary_block = stats.get("summary") if isinstance(stats.get("summary"), dict) else {}
        session_verified = stats.get("session_verified", summary_block.get("session_verified"))
        stop_reason = stats.get("stop_reason", summary_block.get("stop_reason"))
        if session_verified is not None:
            self.session_verified = _coerce_bool(session_verified)
            self._session_verified = self.session_verified
        if stop_reason is not None:
            self.stop_reason = str(stop_reason)
            self._stop_reason = self.stop_reason
        if session_verified is not None or stop_reason is not None:
            self._log(
                f"[yellow]SESSION[/yellow] session_verified={self.session_verified} stop_reason={self.stop_reason}"
            )
            logger.info(
                "SCAN_SESSION: session_verified=%s stop_reason=%s",
                self.session_verified,
                self.stop_reason,
            )
        if stats or path:
            detail = ""
            if stats:
                summary = stats.get("summary") if isinstance(stats.get("summary"), dict) else {}
                tasks = summary.get(
                    "tasks_total",
                    summary.get("tasks", stats.get("tasks_total", stats.get("tasks"))),
                )
                findings = summary.get("findings_total", stats.get("findings_total"))
                attempts = summary.get("attempts_total", stats.get("attempts_total"))
                dedup_saved = summary.get("dedup_saved", stats.get("dedup_saved"))
                dedup_groups = summary.get("duplicate_groups", stats.get("duplicate_groups"))
                dedup_applied = summary.get("dedup_applied", stats.get("dedup_applied"))
                if tasks is not None:
                    detail += f" tasks={tasks}"
                if findings is not None:
                    detail += f" findings={findings}"
                if attempts is not None:
                    detail += f" attempts={attempts}"
                if dedup_saved is not None:
                    detail += f" dedup_saved={dedup_saved}"
                if dedup_groups is not None:
                    detail += f" duplicate_groups={dedup_groups}"
                if dedup_applied is not None:
                    detail += f" dedup_applied={dedup_applied}"
            if path:
                self._log(f"[dim]STATS[/dim] {path}{detail}")
            elif stats:
                self._log(f"[dim]STATS[/dim] in-memory stats received{detail}")
        return stats

    async def _run_active_scan(
        self,
        config: ScanConfig,
        all_scan_targets: list[str],
        auth_headers: dict | None = None,
        post_forms: list | None = None,
    ) -> list[Finding]:
        from pentool.utils.parser import ParsedRequest

        auth_headers = self._sanitize_auth_headers(auth_headers or {})

        findings: list[Finding] = []
        from pentool.utils.finding_dedup import dedupe_findings, finding_key

        persisted_keys: set = set()

        def on_finding(f: Finding) -> None:
            if not self._stop_requested:
                f.scan_tab_uid = config.scan_tab_uid
                f.scan_session_id = config.scan_session_id
                findings.append(f)
                # W11 B2: persist immediately so an interrupted run keeps the
                # finding; the final save below skips keys already written.
                key = finding_key(f)
                if key not in persisted_keys and _persist_finding_now(config.db_path, f):
                    persisted_keys.add(key)
                self._emit(FindingDiscovered(finding=f, scan_source="active", source="scanner"))

        def on_progress(done: int, total: int) -> None:
            self._emit(ScanProgressEvent(done=done, total=total, scanning=True, source="scanner"))

        def on_request(url: str, check_name: str, point_name: str = "") -> None:
            pass

        _on_request_sent = getattr(config, "on_request_sent", None)
        _on_total_estimate = getattr(config, "on_total_estimate", None)

        from pentool.core.config import get_config
        from pentool.utils.http_client import get_shared_http_client

        http_client = get_shared_http_client(follow_redirects=True, extra_headers=auth_headers, cfg=get_config())
        reset_cookies = getattr(http_client, "reset_cookies", None)
        if callable(reset_cookies):
            # One cookie jar per scan: a shared client must not leak a session
            # (or a stale session flag) from a previous scan into this run.
            reset_cookies()
        self._configure_engine(config, http_client)
        if not self._scope_rules:
            self._scope_rules = list({(urlparse(u).netloc or "").lower() for u in config.targets} - {""})
        try:
            explicit_targets = self._dedupe_urls(list(config.targets or []))
            explicit_set = set(explicit_targets)
            extra_targets = [u for u in self._dedupe_urls(list(all_scan_targets or [])) if u not in explicit_set]
            extra_budget = max(0, 80 - len(explicit_targets))
            # Every explicit target must be probed for B2 status accuracy, even
            # when the target list is longer than the form-extraction budget.
            form_urls = explicit_targets + extra_targets[:extra_budget]
            fetched_forms = await self._extract_forms_from_targets(config, form_urls, auth_headers, http_client)
            forms_to_use = self._merge_forms(list(post_forms or []), fetched_forms)
            all_reqs: list = []
            seen_seed_keys: set[tuple] = set()

            def seed_key(request) -> tuple:
                return (
                    str(getattr(request, "method", "GET") or "GET").upper(),
                    str(getattr(request, "url", "") or ""),
                    str(getattr(request, "body", "") or ""),
                )

            def add_seed(request) -> None:
                key = seed_key(request)
                if key in seen_seed_keys:
                    return
                seen_seed_keys.add(key)
                all_reqs.append(request)

            effective_seeds: list = []
            if config.seed_requests:
                for seed_req in config.seed_requests:
                    if is_session_destructive_url(seed_req.url):
                        self._log(f"[yellow]AUTH[/yellow] skip session-destructive seed {seed_req.url}")
                        continue
                    self._strip_empty_seed_auth_headers(seed_req)
                    self._inject_auth_headers(seed_req, auth_headers)
                    effective_seeds.append(seed_req)
                    add_seed(seed_req)
            explicit_seed_urls = {str(getattr(sr, "url", "")) for sr in effective_seeds}
            # Explicit endpoint seeds and proxy-captured requests come BEFORE the
            # crawled GET targets: first-wins dedup must keep their method, body
            # and captured headers instead of an auth-less crawled GET shadowing them.
            for seed_req in list(getattr(self, "_endpoint_seed_requests", []) or []):
                if is_session_destructive_url(seed_req.url):
                    continue
                self._strip_empty_seed_auth_headers(seed_req)
                self._inject_auth_headers(seed_req, auth_headers)
                add_seed(seed_req)
            for seed_req in await self._load_proxy_history_seeds(config, all_scan_targets):
                if is_session_destructive_url(seed_req.url):
                    continue
                self._strip_empty_seed_auth_headers(seed_req)
                self._inject_auth_headers(seed_req, auth_headers)
                add_seed(seed_req)
            explicit_endpoint_urls = getattr(self, "_explicit_endpoint_urls", set()) or set()
            for url in all_scan_targets:
                if url in explicit_seed_urls or url in explicit_endpoint_urls:
                    continue
                add_seed(
                    ParsedRequest(
                        method="GET",
                        url=url,
                        headers=dict(auth_headers),
                        body="",
                    )
                )
            _form_reqs: list = []
            for form in forms_to_use:
                try:
                    action = getattr(form, "action", "")
                    fields = getattr(form, "fields", []) or []
                    if not action.startswith("http") or not fields:
                        continue
                    if self._is_risky_form_action(action):
                        self._log(f"[dim]FORM[/dim] skip POST {action} (destructive action)")
                        continue
                    body = urlencode([(f.name, f.value or "test") for f in fields])
                    form_headers = dict(auth_headers)
                    if not any(str(name).lower() == "content-type" for name in form_headers):
                        # urlencoded() bodies must declare their form Content-Type:
                        # servers ignore body-bearing POSTs without it.
                        form_headers["Content-Type"] = "application/x-www-form-urlencoded"
                    _form_reqs.append(
                        ParsedRequest(
                            method="POST",
                            url=action,
                            headers=form_headers,
                            body=body,
                        )
                    )
                except Exception:
                    logger.debug("ScanService: POST form skipped (bad form data)", exc_info=True)
                    continue
            for form_req in _form_reqs:
                add_seed(form_req)
            self._log(f"[bold green]SCAN[/bold green] Running active checks on [bold]{len(all_reqs)}[/bold] requests…")
            logger.info(
                "ACTIVE_SCAN: targets=%d reqs=%d checks=%s threads=%d delay=%.2fs max_rps=%.1f resume=%s",
                len(all_scan_targets),
                len(all_reqs),
                config.check_names or "all",
                config.threads,
                config.delay_sec,
                config.max_rps,
                config.resume,
            )

            active_findings = await self._scanner.run_active_on_requests(
                seed_requests=all_reqs,
                check_names=config.check_names,
                on_finding=on_finding,
                on_progress=on_progress,
                on_request=on_request,
                on_request_sent=_on_request_sent,
                resume=config.resume,
                on_total_estimate=_on_total_estimate,
            )
            for f in active_findings:
                f.scan_tab_uid = config.scan_tab_uid
                f.scan_session_id = config.scan_session_id
            all_findings = list({id(f): f for f in findings + active_findings}.values())
            # B1: identical findings (type/url/parameter/payload) are reported once,
            # so the console count and the persisted/report rows agree.
            all_findings = dedupe_findings(all_findings)
            remaining = [f for f in all_findings if finding_key(f) not in persisted_keys]
        finally:
            await http_client.close()

        await self._scanner.save_findings(remaining)
        persisted_keys.update(finding_key(f) for f in remaining)

        if config.db_path:
            try:
                from pentool.services.oast import counters

                last_oob = getattr(self._scanner, "last_oob_interaction_id", None)
                fallback = 0
                try:
                    from pentool.modules.scanner import oob as oob_module

                    fallback = int(getattr(oob_module.get_oob_helper(), "last_id", 0) or 0)
                except Exception:
                    logger.debug("ScanService: OOB cursor unavailable", exc_info=True)
                fresh = max(int(last_oob or 0), fallback)
                await counters.flush(config.db_path, received=fresh if fresh > 0 else None)
            except Exception:
                logger.warning("ScanService: OAST counters flush failed", exc_info=True)

        await self._collect_scan_stats(config)
        return all_findings

    @staticmethod
    def _is_seedable_url(url: str) -> bool:
        """True for an absolute, non-templated http(s) URL safe to seed (not logout)."""
        if not url or "{" in url or "}" in url:
            return False
        try:
            parsed = urlparse(url)
        except Exception:
            return False
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            return False
        if (parsed.path or "").startswith("//"):
            return False
        return not is_session_destructive_url(url)

    async def _load_proxy_history_seeds(self, config: ScanConfig, all_scan_targets: list[str] | None = None) -> list:
        """Proxy-journal requests of the current project as active-scan seeds (I3).

        Reads only the request columns (never response bodies) from the project
        DB ``requests`` table, applies the same seed filters as crawled targets
        (scope, static files, session-destructive URLs, template variants) and
        caps the number of seeds; the caller applies the (method, url, body)
        dedup and auth-header merge.
        """
        db_path = str(getattr(config, "db_path", "") or "")
        if not db_path:
            return []
        try:
            seed_limit = int(getattr(config, "max_pages", DEFAULT_MAX_PAGES) or DEFAULT_MAX_PAGES)
        except (TypeError, ValueError):
            seed_limit = DEFAULT_MAX_PAGES
        seed_limit = max(1, min(seed_limit, 10000))
        fetch_limit = min(10000, seed_limit * 5)
        try:
            from pathlib import Path

            if not Path(db_path).is_file():
                return []
            is_scannable_url, path_template = _scannable_filters()
            import aiosqlite

            from pentool.utils.aiosql_daemon import make_aiosqlite_daemon

            pending = aiosqlite.connect(db_path)
            make_aiosqlite_daemon(pending)
            conn = await pending
            try:
                conn.row_factory = aiosqlite.Row
                # A fresh project DB has no `requests` table yet (B6): check the
                # schema first and return [] silently instead of raising a
                # traceback through the broad handler below.
                async with conn.execute(
                    "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'requests' LIMIT 1"
                ) as table_cur:
                    if await table_cur.fetchone() is None:
                        return []
                async with conn.execute(
                    "SELECT method, url, request_headers, request_body, request_body_ref"
                    " FROM requests ORDER BY id DESC LIMIT ?",
                    (fetch_limit,),
                ) as cur:
                    rows = [dict(row) for row in await cur.fetchall()]
            finally:
                await conn.close()
        except Exception:
            logger.debug("ScanService: proxy history unavailable for %s", db_path, exc_info=True)
            return []
        import json as _json

        scope_urls = list(config.targets or []) + list(all_scan_targets or [])
        rules = self._scope_rules or list({(urlparse(u).netloc or "").lower() for u in scope_urls} - {""})
        seeds: list = []
        seen_keys: set[tuple] = set()
        seen_templates: dict[str, int] = {}
        for row in rows or []:
            if len(seeds) >= seed_limit:
                break
            try:
                url = str(row.get("url") or "")
                if not url.startswith(("http://", "https://")):
                    continue
                if not url_in_scope(url, rules):
                    continue
                if not is_scannable_url(url) or is_session_destructive_url(url):
                    continue
                method = str(row.get("method") or "GET").upper() or "GET"
                headers = row.get("request_headers") or {}
                if isinstance(headers, str):
                    try:
                        headers = _json.loads(headers)
                    except (TypeError, ValueError):
                        headers = {}
                if not isinstance(headers, dict):
                    headers = {}
                body = row.get("request_body") or ""
                if not body and row.get("request_body_ref"):
                    try:
                        from pentool.storage.large_body_handler import LargeBodyHandler

                        raw_body = LargeBodyHandler.load(str(row["request_body_ref"]))
                        body = (
                            raw_body.decode("utf-8", errors="replace") if isinstance(raw_body, bytes) else str(raw_body)
                        )
                    except Exception:
                        logger.debug("ScanService: proxy request body ref unreadable", exc_info=True)
                        body = ""
                if not isinstance(body, str):
                    body = str(body)
                key = (method, url, body)
                if key in seen_keys:
                    continue
                tmpl = path_template(url)
                count = seen_templates.get(tmpl, 0)
                if count >= self._MAX_VARIANTS_PER_TEMPLATE:
                    continue
                seen_keys.add(key)
                seen_templates[tmpl] = count + 1
                seeds.append(
                    ParsedRequest(
                        method=method,
                        url=url,
                        headers={str(k): v for k, v in headers.items()},
                        body=body,
                    )
                )
            except Exception:
                logger.debug("ScanService: proxy history row skipped", exc_info=True)
                continue
        return seeds

    def _append_result_targets(self, result, base_url: str, all_scan_targets: list[str], all_forms: list) -> None:
        scope_rules = self._scope_rules or [(urlparse(base_url).netloc or "").lower()]
        if base_url not in all_scan_targets:
            all_scan_targets.append(base_url)
        for page in result.pages:
            if not self._is_useful_endpoint(page, allow_relative=True):
                continue
            if urlparse(page).netloc and not url_in_scope(page, scope_rules):
                self._scope_skipped += 1
                continue
            if page not in all_scan_targets:
                all_scan_targets.append(page)
                self._emit(UrlCrawled(url=page, base_target=base_url, source="spider"))
        for form in result.forms:
            form_url = form.action
            if not form_url or not form_url.startswith(("http://", "https://")):
                continue
            if "{" in form_url or "}" in form_url or (urlparse(form_url).path or "").startswith("//"):
                continue
            if is_session_destructive_url(form_url):
                continue
            if not url_in_scope(form_url, scope_rules):
                self._scope_skipped += 1
                continue
            if form.method.upper() == "GET" and form.fields:
                params = {f.name: f.value or "test" for f in form.fields}
                form_target = urlunparse(urlparse(form_url)._replace(query=urlencode(params)))
                if not self._is_useful_endpoint(form_target):
                    continue
                if form_target not in all_scan_targets:
                    all_scan_targets.append(form_target)
                    self._emit(UrlCrawled(url=form_target, base_target=base_url, source="spider"))
            elif form.method.upper() == "POST":
                all_forms[:] = self._merge_forms(all_forms, [form])
                if form_url not in all_scan_targets:
                    all_scan_targets.append(form_url)
                    self._emit(UrlCrawled(url=form_url, base_target=base_url, source="spider"))
        for ep in result.endpoints:
            ep_url = str(getattr(ep, "url", "") or "")
            ep_method = str(getattr(ep, "method", "GET") or "GET").upper()
            ep_body = str(getattr(ep, "body", "") or "")
            ep_headers = dict(getattr(ep, "headers", None) or {})
            explicit_request = ep_method != "GET" or bool(ep_body) or bool(ep_headers)
            useful = self._is_useful_endpoint(ep_url)
            if not useful and not (explicit_request and self._is_seedable_url(ep_url)):
                # Crawl-link filtering (auth entry points like /login) stays, but
                # an endpoint with an explicit method/body/headers is a concrete
                # request found in the source (e.g. JS fetch POST /api/login).
                continue
            if not url_in_scope(ep_url, scope_rules):
                self._scope_skipped += 1
                continue
            if explicit_request:
                self._endpoint_seed_requests.append(
                    ParsedRequest(method=ep_method, url=ep_url, headers=ep_headers, body=ep_body)
                )
                self._explicit_endpoint_urls.add(ep_url)
                if ep_url not in all_scan_targets:
                    all_scan_targets.append(ep_url)
                    self._emit(UrlCrawled(url=ep_url, base_target=base_url, source="spider"))
                continue
            if ep_url not in all_scan_targets:
                all_scan_targets.append(ep_url)
                self._emit(UrlCrawled(url=ep_url, base_target=base_url, source="spider"))

    async def _crawl_target(
        self,
        base_url: str,
        config: ScanConfig,
        all_scan_targets: list[str],
        all_forms: list,
        *,
        use_cache: bool = True,
    ) -> None:
        if self._spider is None:
            logger.debug("ScanService._crawl_target: no spider configured; skipping crawl for %s", base_url)
            return
        try:
            parsed = urlparse(base_url)
            if parsed.port == 443 and parsed.scheme == "https":
                base_url = urlunparse(parsed._replace(netloc=parsed.hostname))
            elif parsed.port == 80 and parsed.scheme == "http":
                base_url = urlunparse(parsed._replace(netloc=parsed.hostname))

            auth_headers: dict = {}
            if config.seed_requests:
                raw_hdrs = dict(config.seed_requests[0].headers or {})
                auth_headers = extract_auth_headers(raw_hdrs)
            auth_headers = self._sanitize_auth_headers({**auth_headers, **self._auth_headers})
            result = await self._spider.crawl(
                base_url,
                extra_headers=auth_headers,
                db_path=config.db_path,
                use_cache=use_cache,
            )
            if not hasattr(result, "pages"):
                logger.warning(
                    "ScanService._crawl_target: unexpected crawl return type %s — skipping target",
                    type(result).__name__,
                )
                return
            if getattr(result, "auth_headers", None):
                self._auth_headers = self._sanitize_auth_headers({**self._auth_headers, **dict(result.auth_headers)})
            if (
                getattr(config, "hybrid_js", False)
                and is_lightpanda_available()
                and not self._stop_requested
                and len(getattr(result, "pages", [])) < 2
            ):
                try:
                    from pentool.api.spider_api import SpiderAPI, SpiderConfig

                    js_spider = SpiderAPI(config=SpiderConfig(js_render=True))
                    js_result = await js_spider.crawl(
                        base_url,
                        extra_headers=auth_headers,
                        db_path=config.db_path,
                    )
                    if js_result and js_result.pages:
                        self._log(
                            f"[dim]JS[/dim] hybrid crawl recovered {len(js_result.pages)} extra page(s) from {base_url}"
                        )
                        result.pages = list(dict.fromkeys(list(result.pages) + list(js_result.pages)))
                        result.endpoints = list(result.endpoints) + [
                            e for e in js_result.endpoints if not any(x.url == e.url for x in result.endpoints)
                        ]
                        if getattr(js_result, "auth_headers", None):
                            self._auth_headers = self._sanitize_auth_headers(
                                {**self._auth_headers, **dict(js_result.auth_headers)}
                            )
                except Exception as exc:
                    logger.warning("ScanService: hybrid JS crawl failed: %s", exc, exc_info=True)
                    self._log(f"[dim]JS crawl warn:[/dim] {exc}")
            self._log(
                f"[cyan]CRAWL[/cyan] {base_url} → "
                f"{len(result.pages)} pages, "
                f"{len(result.forms)} forms, "
                f"{len(result.endpoints)} endpoints, "
                f"{len(result.js_files)} JS files"
            )

            self._emit(
                SpiderFinished(
                    base_url=base_url,
                    pages_count=len(result.pages),
                    forms_count=len(result.forms),
                    endpoints_count=len(result.endpoints),
                    source="spider",
                )
            )
            self._append_result_targets(result, base_url, all_scan_targets, all_forms)
            await self._record_sitemap_urls(
                config,
                list(all_scan_targets),
                forms=result.forms,
                requests=list(self._endpoint_seed_requests),
            )

        except Exception as exc:
            logger.warning("ScanService._crawl_target error for %s: %s", base_url, exc, exc_info=True)
            self._log(f"[yellow]CRAWL warn:[/yellow] {exc}")
            if base_url not in all_scan_targets:
                all_scan_targets.append(base_url)
