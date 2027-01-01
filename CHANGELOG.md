# Changelog

All notable changes to `pentool-core` are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/).

## [0.7.3] - 2026-12-29

Scanner waves W1-W11 core changes: POST form seeds carry the form `Content-Type`,
fresh crawl on rescan with crawl-cache bypass, run-scoped findings and dedupe key
with method and OAST id, spider query-parameter crawl priority with branch budget
and skip-reason logs, and incremental finding persistence with a stable finding
key for OAST redaction, safe exceptions and a 2s busy timeout.

## [0.7.2] - 2026-12-25

Version alignment with `pentool` 0.7.2 (the `pentool update` CLI fix). No functional
changes in `pentool-core`; the shared 0.7.x train keeps `pentool` and `pentool-core`
versions equal (see `check_versions`).

## [0.7.1] - 2026-12-25

Core fixes for scanner recall, budget/ML hooks and the refreshed package metadata.

### Added

- **ScanConfig budget fields** - `max_requests`, `max_requests_per_target`,
  `max_requests_per_check` (defaults 200000 / 100000 / 30000) passed through
  `ScanService` to `configure_engine` / `start_active_scan` (0/negative = unlimited).
- **ML Phase 1/2 passthrough with release defaults** - `ScanConfig` fields
  `early_stop_cap` (default 12), `payload_order` (default `"prior"`), `ml_triage_mode`
  (default `"enforce"`), `scan_stats_path` and `dedup_tasks` (default `True`) forwarded
  to the PRO scanner engine; `get_scan_stats()` on `ScannerAPI` / `ScanOrchestrator`
  exposes the last run summary. All values remain configurable (0 / `"off"` / `False`
  switch the optimizations off).
- **Per-request auth opt-out** - `ParsedRequest.skip_extra_headers` (respected by
  `HTTPClient.send`; `HTTPClient.get/post` accept `skip_extra_headers=False`) so
  stripped-auth/bypass probes are not re-authenticated by the shared `extra_headers`.
- **README / package metadata refresh** - richer first screen (badges, what/why, package
  table, verified quick usage, links), updated description/keywords/classifiers/URLs and
  canonical AGPL-3.0 LICENSE text. This 0.7.1 upload also refreshes the stale 0.7.0
  package description on PyPI (descriptions are immutable per release).

### Fixed

- **Auth/session**: verified session cookie and Set-Cookie propagation for active probes;
  logout/static form actions and login endpoints skipped.
- **Forms & crawl**: real form actions, final redirected URL capture, distinct path
  targets kept (`/users/v1/<name>` path point; bWAPP SSRF seed reachable), reused
  SiteMap/cache POST forms preserved.
- **Metadata**: license file detected as AGPL-3.0 on GitHub.

### Notes

- `pentool` 0.7.1 and `pentool-mcp` 1.0.3 remain compatible (`pentool-core>=0.7,<0.8`).
- `pentool-mcp` stays on its independent 1.0.x line (1.0.3, no change).

## [0.7.0] - 2026-12-24

First stable release of `pentool-core` as a standalone package: the shared backend of
Pentool (config, storage, API, services, modules, export and proxy) with no TUI
dependencies.

### Added

- **Shared core package** - `pentool.core`, `pentool.utils`, `pentool.modules`,
  `pentool.storage`, `pentool.services`, `pentool.api`, `pentool.export` and
  `pentool.proxy`, extracted from the `pentool` repository.
- **TUI-free import contract** - core modules import with `textual`, `pyarrow`, `rich`,
  `textual-fastdatatable` and `pyperclip` blocked; the interactive UI and CLI stay in the
  `pentool` package.
- **ML layer client** - `LocalModelBackend` speaks the local sidecar HTTP v1 API
  (`GET /v1/health`, `POST /v1/generate`) with a per-process bearer token and audit
  logging; the process logs and gateway state use ML/local-model wording.
- **AI config keys** - `ai_host`, `ai_port`, `ai_model_path`, `ai_auto_start`, with
  legacy `ai_mcp_*` YAML keys loaded as deprecated aliases (with a warning) for one
  release; new keys are always written.
- **Lightpanda cross-platform policy** - Linux/WSL JS rendering bootstrap with consent;
  non-Linux platforms report `browser: unavailable (platform)` and fall back to plain
  HTTP without attempting a download.

### Changed

- `pentool` and `pentool-mcp` require `pentool-core>=0.7,<0.8`.
- `pentool ai setup` no longer performs runtime `pip install` or creates a local server
  stub; it downloads the optional GGUF model and checks the `pentool-ml` sidecar.
- Model weights remain private and optional: without model files AI tools degrade
  gracefully and scans continue without AI.

### Notes

- `pentool-mcp` 1.0.0 is the Agent MCP server/skills/installer companion package; `pentool`
  0.7.0 is the TUI/CLI application on the same 0.7.0 train.
- License: AGPL-3.0 (see [LICENSE](LICENSE)).
