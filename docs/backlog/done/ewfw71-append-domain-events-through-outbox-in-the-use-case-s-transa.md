---
title: 'Append domain events through `outbox` in the use case''s transaction (done 2026-11-02 for `user.registered` and `user.deleted`)'
priority: p2
section: identity
topics:
    - identity
---

add an optional `Deps.Transactor` over `pgkit.Transactor` (ADR 0006, accepted), an `outbox.Writer` and a `Sink` that publishes through `natskit`. The Relay and the Postgres writer exist (outbox v0.3.0); what is missing is the identity side and a named consumer for the events

Shipped 2026-11-02: `identity.Event`/`EventWriter`, `Deps.Transactor`, `WithEvents`, `ErrEventsNeedTransactor`, the `outboxevents` adapter (the only package that imports the kit, enforced by `internal/archtest`), `identitytest.WithOutboxEvents`, and the `user.registered` / `user.deleted` appends inside `Register` and the account erasure, with unit tests and the Postgres atomicity case. `login.failed` stays out on purpose (no row to be atomic with).

The rest of the catalog and the deployment's relay continue in the follow-up item.

plan: [adoption plan, A3b](../../plans/2026-10-26-better-auth-adoption.md)
design: [identity events through outbox](../../designs/2026-11-01-identity-events-through-outbox.md)
change: [the first two use cases](../../changes/2026-11-02-identity-events-through-outbox.md)
