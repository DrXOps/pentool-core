# Changelog

All notable changes to `pentool-core` are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/).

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
