---
title: 'Append domain events through `outbox` in the use case''s transaction (user registered, login failed, account deleted)'
priority: p2
section: identity
topics:
    - identity
---

add an optional `Deps.Transactor` over `pgkit.Transactor` (ADR 0006, accepted), an `outbox.Writer` and a `Sink` that publishes through `natskit`. The Relay and the Postgres writer exist (outbox v0.3.0); what is missing is the identity side and a named consumer for the events

plan: [adoption plan, A3b](../../plans/2026-10-26-better-auth-adoption.md)
design: [identity events through outbox](../../designs/2026-11-01-identity-events-through-outbox.md), [outbox and notifier as libraries](../../designs/2026-10-31-outbox-and-notifier-libraries.md)
