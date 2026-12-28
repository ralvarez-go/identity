---
status: active
project: identity
date: 2026-11-02
related: [designs/2026-11-01-identity-events-through-outbox.md, adr/0006-transaction-port-for-use-cases.md, adr/0011-outbox-as-built.md]
---

# Domain events through the outbox: the v1 catalog

Identity announces the v1 catalog now, each fact inside the transaction of the change it describes: `user.registered`
(`Register`, `CreateUser`, `EnsureAdmin`, the OAuth first sign-in), `user.email_verified`, `user.password_reset`,
`user.suspended`/`user.reactivated`, `user.totp_enabled`/`user.totp_disabled` and
`impersonation.started`/`impersonation.ended`. What remains is the deployment's relay and a named consumer.

## What was added

- **`identity.Event`, `identity.EventWriter` and the v1 catalog** in `events.go`. The payload is JSON of `user_id`, `pool_id` and,
  when the call acts for one, `application_id`; suspension adds `by` and, for a timed one, `until`; impersonation adds `actor_id`,
  `target_id` and `session_id`; the administrator's deletion adds `by_admin`. No address, name, free-text reason or token ever enters
  a payload.
- **`identity.Deps.Transactor`** (ADR 0006), satisfied by `pgkit.Transactor`, and **`identity.WithEvents(writer)`**. `New` refuses a
  writer without a transactor (`ErrEventsNeedTransactor`), so a mis-wired deployment fails at start-up rather than appending outside
  a transaction. Both are optional: with neither set the use cases run exactly as before.
- **`identity/outboxevents`**, the only package in the module that imports `go.ralvarez.dev/outbox`; `internal/archtest` now enforces
  that, and test support is the exception. It mints each event's id (UUID v7) with `outbox.NewEvent`.
- **`identitytest.WithOutboxEvents()`** wires `outbox/memory` and exposes it as `Service.Outbox`, so a consumer's tests can assert on
  what a flow announced; `WithTransactor` lets a test supply its own.

## What the use cases do

Each one wraps the writes the fact depends on and the append in one `WithinTx`; the mail, the hooks and the background work stay
outside, as before. A failing append fails the use case and the state change rolls back with it.

- `Register` (and `CreateUser`, `EnsureAdmin`, the OAuth first sign-in): the account creation, its verification where it applies,
  and `user.registered`.
- `VerifyEmail`: the token consumption, the verification and `user.email_verified`.
- `ResetPassword`: the consumption, the new hash and `user.password_reset`; the sessions are revoked after it, as before.
- `SuspendAccount`/`SuspendAccountFor` and `ReactivateAccount`: the revocation, the status change and the event.
- `EnableTOTP`/`DisableTOTPFresh`: the store write, the backup-code deletion and the event.
- `Impersonate`/`EndImpersonation`: the token issuance or logout and the event.

Not in v1, on purpose: `login.failed` (a failed login has no row to be atomic with, and the lockout counters may live in Valkey; the
observer and the audit trail cover it), `ReactivateExpired` (a bulk sweep with no per-user ids to aggregate on) and the verification
that happens while claiming a pending OAuth account.

## What is left, and what gates it

The deployment half: identity service applying `outbox/postgres.Migrations` next to identity's, running `outbox.Relay` with a
`natskit` sink, and `contracts` carrying `identity.events.v1` if the payloads become protobuf. The design gates that on a named
consumer; until one asks, the library appends and nobody publishes.

## Verification

Unit: every catalog entry appends the expected type and payload, a failing writer fails the use case, no writer announces nothing,
`New` rejects a writer without a transactor, and the in-memory outbox adapter is exercised once. Postgres (testcontainers,
`identitytest/postgres`): a committed registration leaves the user and the event; a failing append leaves neither, so the two commit
or roll back together.
