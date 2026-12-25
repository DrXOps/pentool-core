# pentool-core

[![PyPI version](https://img.shields.io/pypi/v/pentool-core)](https://pypi.org/project/pentool-core/)
[![Python versions](https://img.shields.io/pypi/pyversions/pentool-core)](https://pypi.org/project/pentool-core/)
[![CI](https://github.com/DrXOps/pentool-core/actions/workflows/ci.yml/badge.svg)](https://github.com/DrXOps/pentool-core/actions)
[![License: AGPL v3](https://img.shields.io/badge/License-AGPL%20v3-blue.svg)](LICENSE)

Shared core of [Pentool](https://github.com/DrXOps/pentool) — the terminal web-pentesting suite.
It ships the `pentool` namespace packages used by both the TUI and the MCP server, without TUI
dependencies (`textual`, `pyarrow`, `rich`, `pyperclip`).

**Why it exists:** the proxy, scanner, storage, services and API are useful on their own (the MCP
server and `pentool-pro` consume them), so they live in one library that both the TUI/CLI package
and the agent-facing packages depend on.

**Who installs it:** `pentool` and `pentool-mcp` depend on it and install it automatically;
`pentool-pro` (private wheels) builds on it. If you only want the terminal UI,
install [`pentool`](https://pypi.org/project/pentool/) — it pulls the core in.

## What is inside

| Package | Contents |
|---|---|
| `pentool.core` | configuration, event bus, licensing, plugin manager, SQLite DB schema, logging |
| `pentool.utils` | async HTTP client, request parser, HTML forms, rate limiting, auth headers, cloud sync |
| `pentool.modules` | domain modules: proxy daemon, intruder, repeater, decoder, comparer, sequencer, spider, OAST |
| `pentool.storage` | SQLite storages for proxy history, intruder, scanner tabs, target site map |
| `pentool.services` | orchestration: scan service, OAST collaborator, AI gateway, target service, crash reporting |
| `pentool.api` | facades over the modules (`ProxyAPI`, `ScannerAPI`, `SpiderAPI`, …) for the TUI, CLI and MCP |
| `pentool.export` | reports: HTML, Markdown, HackerOne, Bugcrowd, DefectDojo |
| `pentool.proxy` | the proxy process: daemon, CA handling, match/replace engine |
| `pentool.collections`, `pentool.payloads`, `pentool.plugins` | shared data structures, payload sets and plugin contracts |

The unit tests for these packages ship in this repository (`tests/`); the TUI tests, CLI tests and
the TUI/CLI code live in [`DrXOps/pentool`](https://github.com/DrXOps/pentool).

## Install

```bash
pip install pentool-core
```

Requires Python 3.10 or newer. Runtime dependencies: `aiohttp`, `aiosqlite`, `beautifulsoup4`,
`lxml`, `cryptography`, `pyyaml`, `psutil`.

## Quick usage

```python
import asyncio

from pentool.api.decoder_api import decode_smart, encode_op
from pentool.core.db_schema import init_db


async def main() -> None:
    # SQLite schema for proxy history, findings, site map and scanner tabs
    await init_db("project.db")
    encoded = encode_op("URL Encode", "hello world")
    print(encoded)               # hello%20world
    print(decode_smart(encoded))  # hello world


asyncio.run(main())
```

The API facades in `pentool.api` (decoder, comparer, sequencer, proxy, repeater, intruder, spider,
target) wrap the modules for the TUI, CLI and MCP layers. For a full project workflow use the
TUI/CLI in [`pentool`](https://github.com/DrXOps/pentool) (`uv tool install pentool`) or the
agent-facing MCP server ([`pentool-mcp`](https://github.com/DrXOps/pentool-mcp)).

## Links

- TUI and CLI: [DrXOps/pentool](https://github.com/DrXOps/pentool)
- Agent MCP server: [DrXOps/pentool-mcp](https://github.com/DrXOps/pentool-mcp)
- Local AI sidecar: [DrXOps/pentool-ml](https://github.com/DrXOps/pentool-ml)
- Website and docs: [pentool.pro](https://pentool.pro)
- Changelog: [CHANGELOG.md](CHANGELOG.md) (TUI/core release train)

## Status

`pentool-core` 0.7.0 — the split release: core, utilities, domain modules, storage, services, API
facades, export, proxy, collections, payloads and plugins live here. The `pentool` namespace is
unchanged (`pentool.core`, `pentool.utils`, `pentool.modules`, `pentool.storage`,
`pentool.services`, `pentool.api`, `pentool.export`, `pentool.proxy`). Public beta: public APIs
may still change between minor releases.

## License

AGPL-3.0. See [LICENSE](LICENSE).
