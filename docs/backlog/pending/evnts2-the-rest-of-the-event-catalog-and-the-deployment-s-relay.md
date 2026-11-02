---
title: 'The rest of the event catalog and the deployment''s relay'
priority: p3
section: identity
topics:
    - identity
---

`user.registered` and `user.deleted` already append inside their use case's transaction (see the closed item). What is left of the
design:

- **The catalog**, one use case at a time: `user.email_verified` (`VerifyEmail`), `user.password_reset` (`ResetPassword`),
  `user.suspended`/`user.reactivated` (`SuspendAccount`, `SuspendAccountFor`, `ReactivateAccount`, `ReactivateExpired`, and the
  suspension by an administrator), `user.totp_enabled`/`user.totp_disabled`, `impersonation.started`/`impersonation.ended`. Each needs
  its writes wrapped in `WithinTx` and a unit + Postgres atomicity case, as the first two had.
- **The other creation paths** that announce `user.registered`: OAuth first sign-in and email sign-in, when they create an account.
- **The deployment half**: identity-service applies `outbox/postgres.Migrations` next to identity's (version table
  `outbox_schema_version`) and runs `outbox.Relay` with a `natskit` sink that maps the type to a subject such as
  `ralvarez.identity.event.v1.<pool>.user.registered`. `contracts` gets `identity.events.v1` if the payloads become protobuf.
- **A named consumer.** The design gates the rest on one: finance purging a user's data on `user.deleted`, a CRM sync, or the
  welcome mail moving off the After hook.

design: [identity events through outbox](../../designs/2026-11-01-identity-events-through-outbox.md)
