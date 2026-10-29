---
status: done
project: identity
date: 2026-10-28
related: [adr/0006-transaction-port-for-use-cases.md, plans/2026-10-28-tenant-isolation-rollout.md]
---

# The Postgres stores join a transaction carried by the context

## Why

[ADR 0006](../adr/0006-transaction-port-for-use-cases.md) (accepted) needs every store to participate in one
transaction, for the outbox and for row-level security, which sets the pool once per transaction.

## What changed

- `pgkit` v0.10.0 adds `ContextDB` and `Transactor`; identity now requires it.
- Each Postgres `NewStore` builds its sqlc `Queries` over `pgkit.NewContextDB(pool)`.
- `SaveBackupCodes` and `RepointApplication` used a private `RunInTx`; they now use `Transactor.WithinTx`, so inside
  an outer transaction they join it.
- A store bound to a caller's transaction (the conformance harness) is unchanged.

## What did not change

No use case opens a transaction, so behavior is the same until `Deps.Transactor` is wired. The throttle keeps its
own pool (its counters are not tenant data and need no atomicity with other writes).

## Tests

`TestAudit_JoinsATransactionCarriedByTheContext` (rollback leaves nothing, commit leaves one event); the existing
store, conformance and migration suites pass.
