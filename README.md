# pentool-core

Shared core of Pentool: configuration, storage, API, services, security modules, export and proxy.
It contains no TUI dependencies — the terminal UI and CLI stay in the `pentool` package.

## Install

```bash
pip install pentool-core
```

Requires Python 3.10 or newer.

## Status

This repository is currently at the M1 scaffold stage: package layout and metadata are in place
(`pentool-core` 0.7.0a1), and the core packages are moved here in M2. The `pentool` namespace is
unchanged (`pentool.core`, `pentool.utils`, `pentool.modules`, `pentool.storage`,
`pentool.services`, `pentool.api`, `pentool.export`, `pentool.proxy`).

The split plan is tracked in the
[Pentool MCP-split spec](https://github.com/DrXOps/pentool/blob/develop/develop/specs/MCP-SPLIT.md).

## License

AGPL-3.0. See [LICENSE](LICENSE).
