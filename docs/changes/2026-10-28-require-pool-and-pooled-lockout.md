---
status: done
project: identity
date: 2026-10-28
related: [designs/2026-10-28-tenant-isolation-threat-model.md, plans/2026-10-28-tenant-isolation-rollout.md]
---

# A pool can be required, and the lockout is per pool

## Why

Threat model F1 (`scope.Pool` fails open to the default pool) and F4 (lockout counters shared across pools).

## What changed

- `scope.HasPool`, `scope.RequirePool`, `scope.ErrNoPool`. `scope.Pool` is unchanged.
- `WithRequiredPool()` on the Postgres and in-memory user stores: a guard at the top of each of their exported methods
  returns `scope.ErrNoPool` when the context has no pool. Opt-in.
- `auth.loginKey` and `auth.stepUpKey` take the context. Outside the default pool the prefix becomes
  `login@<pool>:` / `stepup@<pool>:`; the default pool keeps `login:` / `stepup:`.

## Deviation from the plan

The plan named `Config.MultiPool`. The stores are built by the consumer and handed to `identity.New` in `Deps`, so a
config flag could not reach them; the option sits on the stores instead. Only the user stores take it so far: the auth,
`pat` and tenancy stores resolve their pool through the user (no `pool_id` of their own) and get it with the
denormalised column in phase C1.

## Tests

`scope` unit tests; a required-pool case per user adapter; `TestLimiterKeysAreScopedByPool`, which also checks that a
submitted address shaped like a pooled key cannot reach another pool's counter. `go test ./...` passes.
