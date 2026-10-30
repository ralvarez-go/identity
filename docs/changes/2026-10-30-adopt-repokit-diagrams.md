---
status: done
project: identity
date: 2026-10-30
related: [guides/privilege-model.md]
---

# The diagram tool is repokit's

## Why

The tool that keeps `docs/diagrams/*.mmd` and the markdown blocks in sync was a copy under
`cmd/diagrams`. `email` and `webpush` have inline diagrams and need the same thing, so the code moved to
[`repokit`](https://github.com/ralvarezdev/repokit) v0.1.0 as the `repokit/diagrams` package and its
`cmd/diagrams` CLI, and this module consumes it instead of carrying its own.

## What changed

- `go.mod` pins `github.com/ralvarezdev/repokit v0.1.0` with a `tool` directive, so the binary is built from
  the module cache and `go.sum` verifies it.
- `task diagrams` and `task diagrams:check` run `go tool diagrams`; `cmd/diagrams` and its test are gone.
- The marker contract (`<!-- diagram: docs/diagrams/<name>.mmd -->` … `<!-- /diagram -->`) and the behavior are
  the same: the tool is fence-aware, rewrites every block, reports stale blocks and orphan sources, and fails on a
  malformed block or a missing source.
- `task diagrams:render` still renders the sources with `mermaid-cli`; it is not part of the gate.

## Impact and migration

No library API change. A fresh clone fetches the tool with any Go command (`go mod download`, `task check`); the
gate runs `diagrams:check` exactly as before. The repository-level README points at `repokit`.

## Verified

| Claim | Command |
|---|---|
| The blocks are in sync through the pinned tool | `go tool diagrams -check` |
| The tool is the one the module pins | `go tool -n diagrams`; `grep repokit go.mod` |
| Nothing else moved | `task check`; `go test -p 1 ./...`; `docs_lint.py docs` |
