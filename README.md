# pentool-core

Shared core of Pentool: configuration, storage, API, services, security modules, export and proxy.
It contains no TUI dependencies — the terminal UI and CLI stay in the `pentool` package.

## Install

```bash
pip install pentool-core
```

Requires Python 3.10 or newer.

## Status

`pentool-core` 0.7.0 — the shared core packages: `core`, `utils`, `modules`, `storage`,
`services`, `api`, `export`, `proxy`, `collections`, `payloads` and `plugins`. It has no TUI
dependencies; the TUI and CLI live in the `pentool` package, and the unit tests for these
packages ship in this repository. The `pentool` namespace is unchanged (`pentool.core`,
`pentool.utils`, `pentool.modules`, `pentool.storage`, `pentool.services`, `pentool.api`,
`pentool.export`, `pentool.proxy`).

## License

AGPL-3.0. See [LICENSE](LICENSE).
