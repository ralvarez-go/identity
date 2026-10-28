---
adr: 3
status: proposed
date: 2026-10-26
project: global
---

# One outbox kit for jobs and events, port first

## Context

The transactional outbox already exists three times, written separately:

- `notifier-service`: `outbox` (the delivery job queue: `attempts`, `next_attempt_at`,
  `lease_token`, claimed with `FOR UPDATE SKIP LOCKED`, per-channel indexes) and `event_outbox`
  (outcome events: `published_at`, `publish_tries`, ordered per aggregate, purged once
  published). Its `Outbox` port has `Claim`, `ClaimToken`, `Acquire`, `Finish`, `Reschedule`,
  `Defer`, and a `Pruner`.
- `finance-platform-bus` and `ralvagym-bus`: an `auditbus` package each, with an
  `audit_outbox` table (`event_id`, `payload`, `attempts`, `next_attempt_at`).

`identity` needs a fourth: its hooks-and-events work (see the
[adoption plan](../plans/2026-10-26-better-auth-adoption.md)) has to publish "user registered",
"login failed", "account deleted" without losing the event or announcing one whose state
change rolled back. The `notifier-service` README states the rule the others follow:
Postgres is the authority and NATS only distributes.

Two different things are called "outbox" here, and they should stay two:

- **Queue** — work to be done, claimed by a worker under a lease, retried with backoff,
  finished or failed. Order does not matter, exactly-one worker at a time does.
- **Relay** — facts to be announced, written in the same transaction as the state change,
  published at least once in order per aggregate, then purged.

## Options considered

- **A. Keep one copy per service** — no coupling, but a fourth copy, and the lease-token and
  ordering fixes the notifier has already paid for would be rediscovered in each.
- **B. A shared kit, port first** — a Go module declaring the two ports, with a Postgres
  adapter, an in-memory adapter and a conformance suite. Consumers may implement the port on
  their own tables.
- **C. An external Postgres job queue (for example River)** — less code to own, but its own
  schema and runtime model, and it covers the queue and not the ordered relay. Relevant only
  to the Queue half, which this ADR defers (see Decision 1); compare it when the Queue is
  extracted, not before accepting the Relay.
- **D. Put it in `natskit`** — wrong layer: the broker only distributes, the database is the
  authority.

## Decision

Choose **B**, starting with the Relay only.

1. A new module `outbox`, named like `ratelimit` and `tick`, in a root package that has no
   third-party imports. It ships the `Relay` port first. The `Queue` port is specified below
   but extracted later: it has one consumer today (the notifier), and identity needs only the
   Relay. The kit rule is to extend a kit when a second consumer imports it.
2. `Queue` (deferred) is the notifier's `Outbox` without delivery vocabulary: claim, acquire
   (with lease token), finish, reschedule, defer, prune. Backoff with jitter and the
   permanent-failure flag (`IsPermanent()`) move with it. Compare River before extracting it.
3. `Relay` is `event_outbox`: append **in the caller's transaction**, read unpublished rows in
   order per aggregate, mark published, count publish tries, purge. Delivery is at least once;
   subscribers dedupe on the event id, as the notifier's events already require.
4. Adapters are sibling packages: `outbox/postgres` (pgx, table name and the standard columns
   as configuration) and `outbox/memory`. A conformance suite runs the same scenarios against
   both, as the notifier does across its transports.
5. The port is the contract, not the schema. A consumer with existing tables, the notifier
   first, implements the port on them and changes no stored data. Schema shipped by the kit
   follows [ADR 0001](0001-feature-modules-own-slice-ports-and-migrations.md): its own
   embedded migrations and version table.
6. Adoption order: the kit is built from the notifier's code and tests; the notifier adopts it
   with no schema change; `identity` is the first new consumer; the two `auditbus` packages
   move when they are next touched.

## Consequences

- One tested implementation of leases, ordering and backoff instead of four.
- `identity` events need a way to append in the same transaction as the use case's writes.
  `pgkit.RunInTx(ctx, Beginner, func(pgx.Tx) error)` exists, but a root use case spans several
  stores and the root imports no driver, so the open question is a transaction port that
  carries the transaction without exposing `pgx.Tx`. The same applies to `Relay.Append`, whose
  package has no third-party imports. That port is plan item A6 and needs its own ADR before
  this one is accepted; it is [ADR 0006](0006-transaction-port-for-use-cases.md) (proposed).
- The notifier's `Outbox` carries delivery concerns (`SentSince` rate limits, paused
  applications). Those stay in the notifier and wrap the generic queue; separating them is
  the main design risk of the extraction.
- One more module to version. Keep the surface small: nothing that only the notifier uses
  goes into the kit.
- Revisit if an external queue is shown to cover the Relay too; it does not today.
