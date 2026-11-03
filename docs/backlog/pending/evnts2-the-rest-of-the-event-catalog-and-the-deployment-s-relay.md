---
title: 'The deployment''s relay for the identity events (the library side is built)'
priority: p3
section: identity
topics:
    - identity
---

**Deferred 2026-11-02:** the owner keeps the consumer for a real need; the envelope is published and waits. The relay and the
typed contract are built (identity-service `IDENTITY_EVENTS=nats`, contracts `v0.31.0`).

**The relay is built** (identity-service, `v3.1.0`): `IDENTITY_EVENTS=nats` applies the outbox schema, appends through
`Deps.Transactor` + `WithEvents`, and runs `outbox.Relay` publishing `ralvarez.identity.event.v1.<pool>.<type>`. What is left is the
typed contract and a consumer.

The library announces the v1 catalog already (`user.registered`, `user.email_verified`, `user.password_reset`, `user.suspended`,
`user.reactivated`, `user.totp_enabled`, `user.totp_disabled`, `user.deleted`, `impersonation.started`,
`impersonation.ended`), each inside its use case's transaction. What is left is gated on a named consumer:

- ~~**`contracts`**~~ Done (`v0.31.0`): `ralvarezdev.identity.events.v1.IdentityEvent`, and identity-service's sink maps the
  library's JSON onto it before publishing. An unknown type still travels as an envelope with no payload.
- **A named consumer.** Candidates: finance purging a user's data on `user.deleted`, a CRM or billing sync, the welcome mail moving
  off the After hook.
- **Two catalog holes**, if a consumer needs them: `ReactivateExpired` (a bulk sweep with no per-user ids) and the verification that
  happens while claiming a pending OAuth account.

design: [identity events through outbox](../../designs/2026-11-01-identity-events-through-outbox.md)
change: [the v1 catalog](../../changes/2026-11-02-identity-events-through-outbox.md)
