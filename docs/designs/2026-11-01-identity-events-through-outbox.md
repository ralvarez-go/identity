---
status: active
project: global
date: 2026-11-01
related: [adr/0003-shared-outbox-kit.md, adr/0006-transaction-port-for-use-cases.md, adr/0011-outbox-as-built.md, designs/2026-10-31-outbox-and-notifier-libraries.md, plans/2026-10-26-better-auth-adoption.md]
---

# Identity domain events through `outbox`

Plan item A3b: identity announces what happened to an account (registered, deleted, suspended...) so another service can react
without polling or sharing a database. Steps 1-3 are built: the port, `Deps.Transactor`, `WithEvents`, the `outboxevents` adapter,
and `user.registered` / `user.deleted` from their use cases (see
[the change note](../changes/2026-11-02-identity-events-through-outbox.md)). The rest of the catalog and the deployment's relay
wait for a named consumer (see [Open questions](#open-questions)).

## What exists today, and why it is not enough

- **After hooks** (`WithAfterRegister`, `WithAfterLogin`, `WithAfterDeleteAccount`, `WithAfterSuspend`, `WithAfterResetPassword`,
  impersonation) run synchronously **after** the state change, on the caller's context, outside any transaction. They cannot fail
  the use case, and a crash between the commit and the hook loses the call. They are the right place for a webhook or a metric, and
  the wrong place for a fact another service must not miss.
- **The `Observer`** reports login, refresh and hasher outcomes for metrics. It is not a delivery mechanism.
- **The audit trail** is append-only history inside identity for operators. Other services do not read it.
- **Use cases span stores without a transaction.** `Register` is `users.Create`, then `IssueOTT`, then mail; `eraseAccount` is
  `revokeAllCredentials`, `removeLinkedAccounts`, `users.Delete`. Each Postgres store builds its queries over `pgkit.ContextDB`, so
  [ADR 0006](../adr/0006-transaction-port-for-use-cases.md)'s ambient transaction already works: a store call made inside
  `WithinTx` joins it. What is missing is the `Deps.Transactor` and a writer to append to.

## Approach

Add two optional things, both off by default, so nothing changes for a deployment that does not use them:

1. `Deps.Transactor` (ADR 0006): `WithinTx(ctx, fn)`, satisfied by `pgkit.Transactor`.
2. An event writer, set with an option: `identity.WithEvents(writer EventWriter)`.

An event-emitting use case runs **its Postgres writes and the append inside one `WithinTx`**. The event exists if and only if the
change committed. Everything that cannot be transactional (the verification mail, a Valkey write, the After hooks) stays outside, as
today.

```
Register:      WithinTx{ users.Create ; Append(user.registered) }  ->  IssueOTT  ->  send mail  ->  After hooks
eraseAccount:  WithinTx{ revokeAllCredentials ; removeLinkedAccounts ; users.Delete ; Append(user.deleted) }  ->  After hooks
```

`New` refuses to start when an `EventWriter` is set without a `Transactor` (`ErrEventsNeedTransactor`, like `ErrMultiPoolConfig`):
a mis-wired deployment fails at start-up, not on the first request, and the outbox's own `ErrNotInTx` is the second line of defence.

## Components and interfaces

**The port is identity's own, and names no `outbox` type.** The root imports no adapter or driver; it also should not make the
outbox kit a dependency of every identity consumer.

```go
// Event is one fact identity announces. Payload is JSON of ids and short codes, never secrets or personal data.
type Event struct {
    OccurredAt  time.Time
    Type        string // "user.registered", "user.deleted"... see the catalog
    AggregateID string // the user id: one user's events keep their order
    Payload     []byte
}

// EventWriter appends in the caller's transaction (outbox.Writer is its shape).
type EventWriter interface {
    Append(ctx context.Context, events ...Event) error
}
```

An adapter package, **`identity/outboxevents`**, implements `EventWriter` over `outbox.Writer` (mapping `Event` to `outbox.Event`
with a minted UUID v7). It is the only package that imports `go.ralvarez.dev/outbox`; the `internal/archtest` rules get one more
line for it, and `identitytest` uses `outbox/memory`. A deployment that would rather skip the indirection can write its own
`EventWriter`.

**Catalog (version 1).** Only facts whose state change is in Postgres in one use case, so atomicity means something. `Type` carries
the version only when it changes (`user.registered`, later `user.registered.v2`); the payload always has `pool_id` and, when the
call has one, `application_id`.

| Type | Emitted by | Payload (besides the pool and application) |
|---|---|---|
| `user.registered` | `Register`; the other paths that create a user (OAuth, email sign-in), to be listed when built | `user_id` |
| `user.email_verified` | `VerifyEmail` | `user_id` |
| `user.password_reset` | `ResetPassword` | `user_id` |
| `user.suspended`, `user.reactivated` | `SuspendAccount`/`SuspendAccountFor`, `ReactivateAccount` and `ReactivateExpired` | `user_id`, `reason` code, `by` (actor id), `until` |
| `user.deleted` | `eraseAccount` (self, admin) | `user_id`, `by_admin` |
| `user.totp_enabled`, `user.totp_disabled` | `EnableTOTP`, `DisableTOTPFresh` | `user_id` |
| `impersonation.started`, `impersonation.ended` | `Impersonate`, `EndImpersonation` | `actor_id`, `target_id`, `session_id` |

Not in v1, on purpose: `login.succeeded` and `login.failed` (a failed login has no row to be atomic with; the lockout counters may
sit in Valkey, and the Observer and the audit trail already cover them), refresh rotations, and anything per request.

**Payload rule.** Ids and short codes only, as the notifier's events do. No email address, name, password hash or token. A consumer
that needs the address asks identity for it by `user_id`. See the open question on this.

**Ordering and delivery.** `AggregateID` is the user id, so one user's events are published in order; delivery is at least once and a
consumer dedupes on `Event.ID` (the outbox contract, [ADR 0011](../adr/0011-outbox-as-built.md)). Insert order is the order of the facts only if two
use cases on one user cannot commit out of order; that has to be checked per use case when each is built (step 4), and the kit's
note on concurrent appends applies.

**Who publishes.** Identity only appends. The **deployment** runs `outbox.Relay` against the same database and supplies the `Sink`
(for identity-service, `natskit` JetStream with the event id as the message id), exactly as `notifier-service` does for its outcome
events. The Sink maps `Type` to a subject such as `ralvarez.identity.event.v1.<pool>.user.registered`, so a subscriber's permissions
can be limited per pool. The library never imports a broker.

**Schema.** The `outbox_events` table must be in the **same database** as identity's tables for the transaction to span them. The
deployment applies the kit's migrations (`outbox/postgres.Migrations`, version table `outbox_schema_version`) next to identity's, per
[ADR 0001](../adr/0001-feature-modules-own-slice-ports-and-migrations.md). The table is deployment infrastructure, not tenant data:
it carries ids only, has no row-level policy, and is read by the relay's own connection. In multi-pool mode the pool id travels in the
payload and in the subject, not in a column.

## Testing

- **Unit, with fakes:** each use case appends the expected `Type` and payload; a failing writer fails the use case; no writer set
  means no append and no behaviour change; `New` rejects a writer without a transactor.
- **Atomicity, on Postgres** (testcontainers, like the store suites): if `users.Create` fails there is no event; if `Append` fails
  there is no user (the transaction rolled back); a rolled-back `eraseAccount` leaves the account and no event. This cannot run on the
  in-memory identity stores, which do not roll back (ADR 0006 decision 5), so it is a Postgres-only conformance case.
- **`identitytest`:** `NewTestService` gains an option that wires `outbox/memory` and a pass-through transactor, so a consumer's tests
  can assert on the events a flow produced without a database.

## Steps

TDD, each one a release-sized commit, additive, off by default.

1. `Event`, `EventWriter`, `Deps.Transactor`, `WithEvents`, `ErrEventsNeedTransactor` (the option and the validation; no use case
   changes yet).
2. `identity/outboxevents` and the archtest rule.
3. `Register` (and the other creation paths) with the Postgres atomicity test: the pattern for the rest.
4. The remaining catalog entries, one use case at a time.
5. `identitytest` wiring; README and CHANGELOG; a change note and the consumer guide.
6. Outside this repository: identity-service runs the migrations and the relay and writes the Sink; `contracts` gets
   `identity.events.v1` if the subject payloads become protobuf.

## Open questions

These need the owner. The first gates the whole item.

1. **Who is the consumer?** A3b was gated on a consumer that names the need. Candidates: finance purging a user's data on
   `user.deleted`; the notifier or an app sending a welcome mail on `user.registered` (today the After hook and the remote notifier
   already cover that); a billing or CRM sync. Without one, this stays designed and unbuilt.
2. **Email in the payload?** Ids only is safest and matches the notifier. If the first consumer is a mail or CRM sync, it will have to
   call back for the address. An opt-in `EventsIncludeEmail` would avoid that at the cost of personal data in a table that is
   pruned only after a week.
3. **JSON or protobuf?** JSON of a small struct in the library keeps it independent of `contracts`; the event-driven standard in this
   workspace prefers protobuf. The suggested split is JSON in the table, protobuf at the Sink in the deployment.
4. **Does the root import `outbox` directly?** This design says no (a port and an adapter package). Importing `outbox.Writer`
   straight in would remove `Event` and the adapter, at the price of every identity consumer depending on the kit.
5. **The v1 catalog.** Is the list above the right first set, and is `login.failed` really out?

## Risks

- A forgotten `WithinTx` makes an append non-atomic — `Append` refuses to run outside a transaction (`ErrNotInTx`), and `New` refuses
  a writer without a transactor.
- A larger transaction holds locks longer (`eraseAccount` revokes, unlinks and deletes in one) — measure it on the existing
  Postgres suites; the sections are short, and the mail and the hooks stay outside.
- An outbox outage now blocks registration, because the append is in the same transaction — it is the same database as identity, so
  an outage that blocks one blocks the other; a deployment that wants registration to survive it leaves events off.
- Personal data creeping into payloads — the payload rule is part of the catalog table, and a test asserts no payload contains the
  address or name used in the flow.
- Insert order is not commit order across concurrent transactions — check, per use case, that concurrent changes to one user cannot
  interleave (a row lock on the user if they can); the kit documents the caller's duty ([ADR 0011](../adr/0011-outbox-as-built.md), decision 7).
