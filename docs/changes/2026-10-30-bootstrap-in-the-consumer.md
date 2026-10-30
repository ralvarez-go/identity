---
status: done
project: identity
date: 2026-10-30
related: [adr/0010-tenant-layer-implementation-decisions.md, adr/0009-tenants-above-pools.md, changes/2026-10-30-ensure-root.md, changes/2026-10-28-cli-validate.md]
---

# The operator bootstrap belongs to the deployment, not to the CLI

## Why

`EnsureRootAdmin` exists ([change](2026-10-30-ensure-root.md)) and the backlog still carried `identity ensure-admin` as the
command that would run it. Building it means constructing an `identity.Service` in the CLI, and `New` requires ten ports:
six of them (pre-auth store, issuer, limiter, TOTP, WebAuthn, mailer) mean nothing to a bootstrap — `EnsureAdmin` touches
only the user store, the auth store, the permission cache and the hasher — and would have to be stubs, which would
let the binary bypass the fail-closed contract `New` exists to enforce. The owner decided on 2026-10-30 that the command is
not built.

## What changed

- `cmd/identity` and `internal/cli` document the decision instead of promising the command: the CLI is `migrate`, `keys`,
  `validate` and `service-accounts`, and the bootstrap is `identity.Service.EnsureRootAdmin`, called by the deployment.
- `AGENTS.md`, the tenant design ([risks](../designs/2026-10-29-tenants-above-pools.md) and sequence) and the `EnsureRoot`
  change note stop naming `ensure-admin` as pending work, so no reader goes looking for a command that will not exist.
- [ADR 0010](../adr/0010-tenant-layer-implementation-decisions.md) records the decision and its reason; the body of
  ADR 0009 is untouched, and its sequence step is superseded by that ADR.

## Not done

The command itself, deliberately. A deployment that wants a one-off command instead of a start-up call builds it around
`EnsureRootAdmin` in its own binary, where the graph already exists.

## Impact and migration

None for callers: no public API changes and no migration. A consumer that waited for `identity ensure-admin` keeps calling
`EnsureRootAdmin` at startup, which is what identity-service does today.

## Verified

| Claim | Command |
|---|---|
| The comments still describe the CLI, and the module builds | `go build ./cmd/... && go vet ./internal/cli/ ./cmd/...` |
