---
status: done
project: identity
date: 2026-10-30
related: [changes/2026-10-30-adopt-repokit-diagrams.md]
---

# The go-architect style guards run in the gate and in CI

## Why

go-architect names three conventions golangci-lint has no linter for: no one-line function bodies, no decorative separator
comments, no inline (anonymous) interfaces. `repokit` already runs them; identity had none. The owner approved adopting
them and running them in CI (2026-10-30).

## What changed

- The three scripts, copied from `repokit` (the same files as the go-architect assets), under `scripts/`.
- `task check:style` (and one target per guard), added to `task check` and so to `task quality`.
- Three steps in `.github/workflows/ci.yml`, after `go vet`.
- The cleanup the guards required, in its own commit before the adoption: 75 one-line bodies split (production and test
  code, mechanically, then `gofmt`) and one inline `interface{ RequiresPool() bool }` in `user/service.go` named
  `poolRequirer`. No behaviour changed. The separator guard found nothing.

## Not done

The anonymous-interface guard runs without `-tests`, as `repokit` does: it checks production code only.

## Impact and migration

None for consumers. A contributor who writes a one-line body or an inline interface now fails `task check` and CI.

## Verified

| Claim | Command |
|---|---|
| The three guards pass on the whole module | `task check:style` |
| Nothing else changed | `go test -p 1 ./...` |
