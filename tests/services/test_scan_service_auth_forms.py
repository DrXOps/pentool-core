"""Core auth/session, form extraction and crawl-cache merge tests for ScanService.

These tests run without the PRO scanner_api overlay: ScanService accepts any
scanner double with configure_engine/run_active_on_requests/save_findings.
"""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest

from pentool.api.spider_api import SpiderAPI
from pentool.core.event_bus import EventBus
from pentool.core.events import ScanFinished
from pentool.modules.spider import FormField, SpiderEndpoint, SpiderForm, SpiderResult
from pentool.services.scan_service import ScanConfig, ScanService
from pentool.utils.parser import ParsedRequest, ParsedResponse


class _FakeScanner:
    def __init__(self) -> None:
        self.last_oob_interaction_id = 0
        self.configured: dict = {}
        self.seed_requests: list = []
        self.saved: list | None = None

    def configure_engine(self, **kwargs) -> None:
        self.configured = kwargs

    async def run_active_on_requests(self, **kwargs):
        self.seed_requests = list(kwargs.get("seed_requests", []))
        return []

    async def save_findings(self, findings) -> None:
        self.saved = findings

    def request_active_stop(self) -> None:
        pass

    def get_findings(self, *args, **kwargs):
        return []


class _FakeSpider:
    def __init__(self, result: SpiderResult | None = None, order: list | None = None) -> None:
        self.result = result or SpiderResult(base_url="https://lab.test/", pages=[])
        self.calls: list[tuple] = []
        self.order = order if order is not None else []
        self.stopped = False

    async def crawl(self, base_url, **kwargs):
        self.calls.append((base_url, kwargs))
        self.order.append("crawl")
        return self.result

    def stop(self) -> None:
        self.stopped = True


class _FakeHttpClient:
    def __init__(
        self,
        pages: dict[str, str] | None = None,
        *,
        fail: bool = False,
        response_urls: dict[str, str] | None = None,
    ) -> None:
        self.pages = pages or {}
        self.fail = fail
        self.response_urls = response_urls or {}
        self.requests: list[ParsedRequest] = []
        self.closed = 0
        self.reset_calls = 0

    async def send(self, request: ParsedRequest) -> ParsedResponse:
        self.requests.append(request)
        if self.fail:
            raise OSError("http unavailable")
        body = self.pages.get(request.url, "")
        return ParsedResponse(
            status=200,
            reason="OK",
            headers={"Content-Type": "text/html"},
            body=body,
            url=self.response_urls.get(request.url, ""),
        )

    def reset_cookies(self) -> None:
        self.reset_calls += 1

    async def close(self) -> None:
        self.closed += 1


def _service(spider: _FakeSpider | None = None) -> tuple[ScanService, _FakeScanner, _FakeSpider]:
    scanner = _FakeScanner()
    fake_spider = spider or _FakeSpider()
    service = ScanService(scanner, fake_spider, EventBus())
    return service, scanner, fake_spider


def _no_cache(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(SpiderAPI, "get_cached_result", MagicMock(return_value=None))
    monkeypatch.setattr(SpiderAPI, "has_cached_result", MagicMock(return_value=False))


@pytest.mark.asyncio
async def test_auto_login_runs_before_crawl_and_auth_headers_reach_seed_and_probes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    order: list[str] = []
    spider = _FakeSpider(order=order)
    _no_cache(monkeypatch)
    http = _FakeHttpClient()
    monkeypatch.setattr("pentool.utils.http_client.get_shared_http_client", MagicMock(return_value=http))

    async def fake_login(**kwargs):
        order.append("login")
        return {"Cookie": "PHPSESSID=sess"}

    monkeypatch.setattr("pentool.utils.auth_login.build_session_headers", fake_login)
    service, scanner, _ = _service(spider)
    seed = ParsedRequest(method="GET", url="https://lab.test/seed", headers={"Cookie": ""})
    config = ScanConfig(
        targets=["https://lab.test/"],
        seed_requests=[seed],
        auto_login=True,
        login=("u", "p"),
        reuse_sitemap=False,
    )

    await service.run(config)

    assert order == ["login", "crawl"], "auto-login must run before the crawl/collection"
    assert spider.calls and spider.calls[0][1]["extra_headers"].get("Cookie") == "PHPSESSID=sess"
    assert seed.headers["Cookie"] == "PHPSESSID=sess", "seed request must carry the session cookie"
    assert scanner.seed_requests
    assert all(req.headers.get("Cookie") == "PHPSESSID=sess" for req in scanner.seed_requests)


@pytest.mark.asyncio
async def test_html_forms_from_target_responses_become_post_seeds(monkeypatch: pytest.MonkeyPatch) -> None:
    target = "https://lab.test/vulnerabilities/exec/"
    html = (
        '<form method="post" action="/vulnerabilities/exec/">'
        '<input type="text" name="ip" value="127.0.0.1">'
        '<input type="submit" name="Submit" value="Submit">'
        "</form>"
    )
    _no_cache(monkeypatch)
    http = _FakeHttpClient(pages={target: html})
    monkeypatch.setattr("pentool.utils.http_client.get_shared_http_client", MagicMock(return_value=http))
    service, scanner, _ = _service()
    seed = ParsedRequest(method="GET", url=target, headers={"Cookie": "PHPSESSID=sess"})
    config = ScanConfig(targets=[target], seed_requests=[seed], reuse_sitemap=False)

    await service.run(config)

    fetch_req = next(req for req in http.requests if req.url == target)
    assert fetch_req.headers.get("Cookie") == "PHPSESSID=sess"
    posts = [req for req in scanner.seed_requests if req.method == "POST"]
    assert len(posts) == 1
    post = posts[0]
    assert post.url == target
    assert post.headers.get("Cookie") == "PHPSESSID=sess"
    assert post.headers.get("Content-Type") == "application/x-www-form-urlencoded"
    assert "ip=127.0.0.1" in post.body
    assert "Submit=Submit" in post.body
    assert any(req.method == "GET" and req.url == target for req in scanner.seed_requests)


@pytest.mark.asyncio
async def test_cached_crawl_merges_explicit_targets_forms_and_filters_junk(monkeypatch: pytest.MonkeyPatch) -> None:
    cached = SpiderResult(
        base_url="https://lab.test/",
        pages=["https://lab.test/cached"],
        forms=[
            SpiderForm(
                action="https://lab.test/post",
                method="POST",
                fields=[FormField(name="q", type="text", value="x")],
            )
        ],
        endpoints=[
            SpiderEndpoint(url="https://lab.test//api.ipinfodb.com/v3/{id}/"),
            SpiderEndpoint(url="https://evil.test/ext"),
            SpiderEndpoint(url="https://lab.test/api/ok"),
        ],
    )
    monkeypatch.setattr(SpiderAPI, "get_cached_result", MagicMock(return_value=cached))
    monkeypatch.setattr(SpiderAPI, "has_cached_result", MagicMock(return_value=False))
    http = _FakeHttpClient()
    monkeypatch.setattr("pentool.utils.http_client.get_shared_http_client", MagicMock(return_value=http))

    def _crawl_must_not_run(self, base_url, **kwargs):
        raise AssertionError("cached crawl should be merged without re-crawling")

    monkeypatch.setattr(SpiderAPI, "crawl", _crawl_must_not_run)
    service, scanner, spider = _service()
    explicit = [
        "https://lab.test/",
        "https://lab.test/rest/products/search?q=apple",
        "https://lab.test/ftp/package.json.bak%00.md",
    ]
    config = ScanConfig(targets=explicit, reuse_sitemap=False)

    await service.run(config)

    urls = [req.url for req in scanner.seed_requests]
    for target in explicit:
        assert target in urls, f"explicit target dropped by cached crawl: {target}"
    assert "https://lab.test/cached" in urls
    assert "https://lab.test/post" in urls
    assert not any("api.ipinfodb" in url for url in urls)
    assert not any("evil.test" in url for url in urls)
    posts = [req for req in scanner.seed_requests if req.method == "POST"]
    assert any(req.url == "https://lab.test/post" for req in posts)
    assert spider.calls == []


@pytest.mark.asyncio
async def test_sitemap_queryless_duplicate_targets_are_dropped(monkeypatch: pytest.MonkeyPatch) -> None:
    service, _scanner, _spider = _service()
    monkeypatch.setattr(
        service,
        "_sitemap_targets_for",
        AsyncMock(
            return_value=(
                [
                    "https://lab.test/vuln/",
                    "https://lab.test/vuln/?id=1",
                    "https://lab.test/",
                ],
                [],
            )
        ),
    )
    config = ScanConfig(
        targets=["https://lab.test/", "https://lab.test/vuln/?id=1"],
        reuse_sitemap=True,
    )

    targets, _forms = await service._collect_targets(config)

    assert targets == ["https://lab.test/", "https://lab.test/vuln/?id=1"]
    assert "https://lab.test/vuln/" not in targets


@pytest.mark.asyncio
async def test_empty_auto_login_cookie_is_rejected_with_warning(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "pentool.utils.auth_login.build_session_headers",
        AsyncMock(return_value={"Cookie": ""}),
    )
    service, _scanner, _spider = _service()
    logs: list[str] = []
    service._log = logs.append

    await service._try_auto_login(ScanConfig(targets=["https://lab.test/"], login=("u", "p")))

    assert service._auth_headers == {}
    assert any("empty session cookie" in line for line in logs)


@pytest.mark.asyncio
async def test_request_budget_defaults_and_overrides_forwarded_to_engine(monkeypatch: pytest.MonkeyPatch) -> None:
    _no_cache(monkeypatch)
    http = _FakeHttpClient()
    monkeypatch.setattr("pentool.utils.http_client.get_shared_http_client", MagicMock(return_value=http))
    service, scanner, _ = _service()

    await service.run(ScanConfig(targets=["https://lab.test/"], reuse_sitemap=False))
    assert scanner.configured["max_requests"] == 200000
    assert scanner.configured["max_requests_per_target"] == 100000
    assert scanner.configured["max_requests_per_check"] == 30000

    scanner.configured = {}
    await service.run(
        ScanConfig(
            targets=["https://lab.test/"],
            reuse_sitemap=False,
            max_requests=0,
            max_requests_per_target=123,
            max_requests_per_check=45,
        )
    )
    assert scanner.configured["max_requests"] == 0
    assert scanner.configured["max_requests_per_target"] == 123
    assert scanner.configured["max_requests_per_check"] == 45


@pytest.mark.asyncio
async def test_login_forms_are_not_post_seeds(monkeypatch: pytest.MonkeyPatch) -> None:
    target = "https://lab.test/vulnerabilities/exec/"
    html = (
        '<form method="post" action="/login.php">'
        '<input type="text" name="username"><input type="password" name="password">'
        '<input type="submit" name="Login" value="Login"></form>'
        '<form method="post" action="/vulnerabilities/exec/">'
        '<input type="text" name="ip" value="127.0.0.1">'
        '<input type="submit" name="Submit" value="Submit"></form>'
    )
    _no_cache(monkeypatch)
    http = _FakeHttpClient(pages={target: html})
    monkeypatch.setattr("pentool.utils.http_client.get_shared_http_client", MagicMock(return_value=http))
    service, scanner, _ = _service()

    await service.run(ScanConfig(targets=[target], reuse_sitemap=False))

    posts = [req for req in scanner.seed_requests if req.method == "POST"]
    assert [req.url for req in posts] == [target]
    assert all("login.php" not in req.url for req in scanner.seed_requests)
    assert "ip=127.0.0.1" in posts[0].body


@pytest.mark.asyncio
async def test_destructive_logout_urls_are_filtered_from_targets_and_form_fetch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cached = SpiderResult(
        base_url="https://lab.test/",
        pages=["https://lab.test/page", "https://lab.test/logout.php", "https://lab.test/login.php"],
        endpoints=[SpiderEndpoint(url="https://lab.test/logout.php")],
    )
    monkeypatch.setattr(SpiderAPI, "get_cached_result", MagicMock(return_value=cached))
    monkeypatch.setattr(SpiderAPI, "has_cached_result", MagicMock(return_value=False))
    http = _FakeHttpClient()
    monkeypatch.setattr("pentool.utils.http_client.get_shared_http_client", MagicMock(return_value=http))
    service, scanner, _spider = _service()

    await service.run(ScanConfig(targets=["https://lab.test/"], reuse_sitemap=False))

    urls = [req.url for req in scanner.seed_requests]
    assert "https://lab.test/page" in urls
    assert not any("logout.php" in url for url in urls)
    assert not any("login.php" in url for url in urls)
    assert not any("logout.php" in req.url for req in http.requests)
    assert not any("login.php" in req.url for req in http.requests)


@pytest.mark.asyncio
async def test_form_fetch_landing_on_login_page_does_not_fabricate_dir_login_action(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    requested = "https://lab.test/vulnerabilities/ai/"
    login_html = (
        '<form method="post" action="login.php">'
        '<input type="text" name="username"><input type="password" name="password">'
        '<input type="submit" name="Login" value="Login"></form>'
    )
    _no_cache(monkeypatch)
    http = _FakeHttpClient(
        pages={requested: login_html},
        response_urls={requested: "https://lab.test/login.php"},
    )
    monkeypatch.setattr("pentool.utils.http_client.get_shared_http_client", MagicMock(return_value=http))
    service, scanner, _ = _service()

    await service.run(ScanConfig(targets=[requested], reuse_sitemap=False))

    urls = [req.url for req in scanner.seed_requests]
    assert not any("login.php" in url for url in urls)
    assert not any("/vulnerabilities/ai/login.php" in url for url in urls)


@pytest.mark.asyncio
async def test_form_without_action_uses_requested_page_url(monkeypatch: pytest.MonkeyPatch) -> None:
    target = "https://lab.test/vulnerabilities/exec/"
    html = '<form method="post"><input type="text" name="ip" value="127.0.0.1"></form>'
    _no_cache(monkeypatch)
    http = _FakeHttpClient(pages={target: html}, response_urls={target: target})
    monkeypatch.setattr("pentool.utils.http_client.get_shared_http_client", MagicMock(return_value=http))
    service, scanner, _ = _service()

    await service.run(ScanConfig(targets=[target], reuse_sitemap=False))

    posts = [req for req in scanner.seed_requests if req.method == "POST"]
    assert [req.url for req in posts] == [target]
    assert "ip=127.0.0.1" in posts[0].body


def test_path_targets_for_distinct_resources_are_not_deduped_together() -> None:
    service, _scanner, _spider = _service()
    users = "http://127.0.0.1:18088/users/v1/name1%27"
    books = "http://127.0.0.1:18088/books/v1/bookTitle1%27"
    targets = service._filter_targets([users, books], explicit_targets=[users, books])
    assert users in targets
    assert books in targets


@pytest.mark.asyncio
async def test_books_path_and_bwapp_ssrf_loopback_seed_reach_active_scan(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    books = "http://127.0.0.1:18088/books/v1/bookTitle1%27"
    ssrf = "http://127.0.0.1:8082/ssrf.php?url=http%3A%2F%2F127.0.0.1%2F&form=submit"
    _no_cache(monkeypatch)
    http = _FakeHttpClient(fail=True)
    monkeypatch.setattr("pentool.utils.http_client.get_shared_http_client", MagicMock(return_value=http))
    service, scanner, _spider = _service()
    config = ScanConfig(targets=[books, ssrf], reuse_sitemap=False)

    filtered = service._filter_targets([books, ssrf], explicit_targets=[books, ssrf])
    assert books in filtered
    assert ssrf in filtered

    await service._run_active_scan(config, [books, ssrf], {}, post_forms=[])

    seed_urls = [req.url for req in scanner.seed_requests]
    assert books in seed_urls
    assert ssrf in seed_urls


@pytest.mark.asyncio
async def test_crawl_target_without_spider_skips_silently(monkeypatch: pytest.MonkeyPatch) -> None:
    scanner = _FakeScanner()
    service = ScanService(scanner, None, EventBus())
    log = MagicMock()
    monkeypatch.setattr("pentool.services.scan_service.logger", log)
    targets: list[str] = []
    forms: list = []

    await service._crawl_target("https://lab.test/", ScanConfig(targets=["https://lab.test/"]), targets, forms)

    assert targets == []
    assert forms == []
    log.warning.assert_not_called()


def test_phase1_config_release_defaults() -> None:
    config = ScanConfig(targets=[])
    assert config.early_stop_cap == 12
    assert config.payload_order == "prior"
    assert config.ml_triage_mode == "enforce"
    assert config.stats_path == ""
    assert config.scan_stats_path == ""
    assert config.dedup_tasks is True

    service, scanner, _ = _service()
    service._configure_engine(config, None)
    assert scanner.configured["early_stop_cap"] == 12
    assert scanner.configured["payload_order"] == "prior"
    assert scanner.configured["ml_triage_mode"] == "enforce"
    assert scanner.configured["scan_stats_path"] == ""
    assert scanner.configured["dedup_tasks"] is True


def test_phase1_explicit_off_overrides_are_forwarded() -> None:
    config = ScanConfig(
        targets=[],
        early_stop_cap=0,
        payload_order=False,
        ml_triage_mode="off",
        dedup_tasks=False,
    )
    service, scanner, _ = _service()
    service._configure_engine(config, None)
    assert scanner.configured["early_stop_cap"] == 0
    assert scanner.configured["payload_order"] is False
    assert scanner.configured["ml_triage_mode"] == "off"
    assert scanner.configured["dedup_tasks"] is False


@pytest.mark.asyncio
async def test_phase1_overrides_are_forwarded_to_engine(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    stats_path = str(tmp_path / "phase1_stats.json")
    _no_cache(monkeypatch)
    http = _FakeHttpClient()
    monkeypatch.setattr("pentool.utils.http_client.get_shared_http_client", MagicMock(return_value=http))
    service, scanner, _ = _service()

    await service.run(
        ScanConfig(
            targets=["https://lab.test/"],
            reuse_sitemap=False,
            early_stop_cap=12,
            payload_order="prior",
            ml_triage_mode="advisory",
            scan_stats_path=stats_path,
            dedup_tasks=True,
        )
    )

    assert scanner.configured["early_stop_cap"] == 12
    assert scanner.configured["payload_order"] == "prior"
    assert scanner.configured["ml_triage_mode"] == "advisory"
    assert scanner.configured["scan_stats_path"] == stats_path
    assert scanner.configured["dedup_tasks"] is True

    # PRO kwarg is scan_stats_path; stats_path is a backwards-compatible alias.
    service._configure_engine(ScanConfig(targets=[], stats_path=str(tmp_path / "direct.json")), None)
    assert scanner.configured["scan_stats_path"] == str(tmp_path / "direct.json")


@pytest.mark.asyncio
async def test_stats_file_written_by_engine_is_exposed_in_service_event_and_log(
    monkeypatch: pytest.MonkeyPatch, tmp_path
) -> None:
    stats_path = tmp_path / "scan_stats.json"
    stats_payload = {
        "tasks": [{"check_name": "xss", "attempts_sent": 3, "hit_index": 2, "stop_reason": "done"}],
        "summary": {
            "tasks_total": 1,
            "by_stop_reason": {"done": 1},
            "duplicate_groups": 4,
            "dedup_saved": 7,
            "dedup_applied": False,
        },
    }
    _no_cache(monkeypatch)
    http = _FakeHttpClient()
    monkeypatch.setattr("pentool.utils.http_client.get_shared_http_client", MagicMock(return_value=http))
    service, scanner, _ = _service()
    logs: list[str] = []
    service._log = logs.append
    events: list = []
    service._bus.subscribe(ScanFinished, events.append)

    async def fake_active(**kwargs):
        # Simulate PRO engine writing per-task stats at end of active scan.
        Path(scanner.configured["scan_stats_path"]).write_text(json.dumps(stats_payload), encoding="utf-8")
        return []

    scanner.run_active_on_requests = fake_active
    config = ScanConfig(
        targets=["https://lab.test/"],
        reuse_sitemap=False,
        scan_stats_path=str(stats_path),
    )

    await service.run(config)

    assert service.scan_stats == stats_payload
    assert service.last_scan_stats == stats_payload
    assert service.scan_stats_path == str(stats_path)
    finished = [e for e in events if isinstance(e, ScanFinished)]
    assert finished and finished[-1].scan_stats == stats_payload
    assert any("STATS" in line and str(stats_path) in line for line in logs)
    assert any("dedup_saved=7" in line and "duplicate_groups=4" in line for line in logs)


@pytest.mark.asyncio
async def test_get_scan_stats_api_is_exposed_without_file(monkeypatch: pytest.MonkeyPatch) -> None:
    stats_payload = {"tasks": [], "summary": {"tasks": 3, "by_stop_reason": {"done": 3}}}
    _no_cache(monkeypatch)
    http = _FakeHttpClient()
    monkeypatch.setattr("pentool.utils.http_client.get_shared_http_client", MagicMock(return_value=http))
    service, scanner, _ = _service()
    scanner.get_scan_stats = AsyncMock(return_value=stats_payload)
    logs: list[str] = []
    service._log = logs.append

    await service.run(ScanConfig(targets=["https://lab.test/"], reuse_sitemap=False))

    assert service.scan_stats == stats_payload
    assert any("STATS" in line and "in-memory" in line for line in logs)


def test_phase1_kwargs_are_skipped_when_facade_lacks_them() -> None:
    class _OldFacade:
        def __init__(self) -> None:
            self.kwargs: dict = {}

        def configure_engine(
            self,
            http_client=None,
            concurrency=None,
            request_delay=None,
            max_rps=None,
            max_requests=None,
            max_requests_per_target=None,
            max_requests_per_check=None,
        ) -> None:
            self.kwargs = {
                "http_client": http_client,
                "concurrency": concurrency,
                "request_delay": request_delay,
                "max_rps": max_rps,
                "max_requests": max_requests,
                "max_requests_per_target": max_requests_per_target,
                "max_requests_per_check": max_requests_per_check,
            }

    facade = _OldFacade()
    service = ScanService(facade, _FakeSpider(), EventBus())
    service._configure_engine(
        ScanConfig(
            targets=[],
            early_stop_cap=8,
            payload_order="prior",
            ml_triage_mode="enforce",
            scan_stats_path="/tmp/stats.json",
            dedup_tasks=True,
        ),
        None,
    )
    assert "early_stop_cap" not in facade.kwargs
    assert "payload_order" not in facade.kwargs
    assert "ml_triage_mode" not in facade.kwargs
    assert "scan_stats_path" not in facade.kwargs
    assert "dedup_tasks" not in facade.kwargs
    assert facade.kwargs["max_requests"] == 200000


@pytest.mark.asyncio
async def test_session_verified_string_false_is_parsed_as_false(monkeypatch: pytest.MonkeyPatch) -> None:
    service, scanner, _ = _service()
    scanner.get_scan_stats = AsyncMock(return_value={"session_verified": "false", "stop_reason": "session_expired"})
    stats = await service._collect_scan_stats(ScanConfig(targets=["https://lab.test/"]))
    assert stats["session_verified"] == "false"
    assert service.session_verified is False
    assert service.stop_reason == "session_expired"

    scanner.get_scan_stats = AsyncMock(return_value={"session_verified": "true", "stop_reason": "done"})
    await service._collect_scan_stats(ScanConfig(targets=["https://lab.test/"]))
    assert service.session_verified is True


@pytest.mark.asyncio
async def test_cookie_jar_is_reset_for_every_scan_run(monkeypatch: pytest.MonkeyPatch) -> None:
    _no_cache(monkeypatch)
    http = _FakeHttpClient()
    monkeypatch.setattr("pentool.utils.http_client.get_shared_http_client", MagicMock(return_value=http))
    service, _scanner, _spider = _service()
    config = ScanConfig(targets=["https://lab.test/"], reuse_sitemap=False)

    await service.run(config)
    first = http.reset_calls
    assert first >= 1, "ScanService did not reset the HTTP client cookie jar before the active scan"

    await service.run(config)
    assert http.reset_calls > first
