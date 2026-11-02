---
status: active
project: identity
date: 2026-11-02
related: [designs/2026-11-01-identity-events-through-outbox.md, adr/0006-transaction-port-for-use-cases.md, adr/0011-outbox-as-built.md]
---

# Domain events through the outbox: the first two use cases

Identity announces two facts now, both inside the transaction of the change they describe: `user.registered`
(`Register`) and `user.deleted` (the owner's deletion and the administrator's). The rest of the catalog waits for a consumer to
ask for it.

## What was added

- **`identity.Event`, `identity.EventWriter` and the v1 catalog** (`user.registered`, `user.deleted`) in `events.go`. The payload is
  JSON of `user_id`, `pool_id` and, when the call acts for one, `application_id`; the administrator's deletion adds `by_admin`. No
  address, name or token ever enters a payload.
- **`identity.Deps.Transactor`** (ADR 0006), satisfied by `pgkit.Transactor`, and **`identity.WithEvents(writer)`**. `New` refuses a
  writer without a transactor (`ErrEventsNeedTransactor`), so a mis-wired deployment fails at start-up rather than appending outside
  a transaction. Both are optional: with neither set the use cases run exactly as before.
- **`identity/outboxevents`**, the only package in the module that imports `go.ralvarez.dev/outbox`; `internal/archtest` now enforces
  that, and test support is the exception. It mints each event's id (UUID v7) with `outbox.NewEvent`.
- **`identitytest.WithOutboxEvents()`** wires `outbox/memory` and exposes it as `Service.Outbox`, so a consumer's tests can assert on
  what a flow announced; `WithTransactor` lets a test supply its own.

## What the two use cases do

`Register` runs `users.Create` and the `user.registered` append in one `WithinTx`; the verification token, the mail and the After
hook stay outside, as before. The account erasure (`DeleteAccountFresh`, `AdminDeleteUser`) runs its revoke, unlink and delete with
the `user.deleted` append in one transaction. A failing append fails the use case, and the state change rolls back with it.

`login.failed` is **not** in v1, on purpose: a failed login has no row to be atomic with, and the lockout counters may live in
Valkey. The observer and the audit trail still cover it.

## What is left, and what gates it

The item stays open for the rest of the catalog (`user.email_verified`, `user.password_reset`, suspension, TOTP, impersonation) one
use case at a time, and for the deployment half: identity-service applying the kit's migrations and running `outbox.Relay` with a
`natskit` sink. The design gates all of it on a named consumer; until one asks, `user.registered` and `user.deleted` are the two
facts that cost nothing to carry.

## Verification

Unit: each use case appends the expected type and payload, a failing writer fails the use case, no writer announces nothing, and
`New` rejects a writer without a transactor. Postgres (testcontainers, `identitytest/postgres`): a committed registration leaves the
user and the event; a failing append leaves neither, so the two commit or roll back together.
