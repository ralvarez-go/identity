---
title: 'Transaction-port ADR (A6): [ADR 0006](../../adr/0006-transaction-port-for-use-cases.md) (proposed) chooses a'
priority: p2
section: identity
topics:
    - identity
---

context-carried transaction behind a driver-free `Transactor{WithinTx(ctx, fn)}`, with the mechanism in `pgkit` (`WithTx`/`TxFromContext` and a context-aware `DBTX` so sqlc queries join with no per-method change); identity adds an optional `Deps.Transactor` and the Relay refuses to append outside a transaction. Acceptance waits for a consumer that needs domain events (A3b)
