---
status: draft
project: global
date: 2026-10-31
related: [designs/2026-11-01-river-vs-own-queue.md, adr/0003-shared-outbox-kit.md, adr/0006-transaction-port-for-use-cases.md, adr/0005-vanity-import-path-and-publication.md]
---

# `outbox` and `notifier` as libraries

Owner decision (2026-10-31): `notifier` is to be a **library**, not only a service. This design
says what that means given how `notifier-service` is built today, what a generic outbox
library looks like, and the order to get there. It refines
[ADR 0003](../adr/0003-shared-outbox-kit.md) (proposed) and does not edit it.

> Correction to an earlier chat answer: it proposed "outbox first, then notifier on top"
> without having read the code. The code says two things differently. The notifier already
> contains **two** outboxes (a job queue and an event relay), and ADR 0003 already decided
> the split. This document is grounded in the files listed in [Evidence](#evidence).

## 1. What `notifier-service` is today

One deployable (`notifier-service`, module root `notifier/`), hexagonal, delivery only. The
decision "should this user be notified" stays in the owning application.

| Piece | Where | What it does | Generic or notifier-specific |
|---|---|---|---|
| Delivery model | `notifier/delivery.go` | `Delivery`, `Channel` (`email`, `push`), `Status` (`queued`/`sent`/`failed`), `EmailMessage`, `PushMessage` | specific |
| Job queue port | `ports.go` `Outbox` | `Claim`, `ClaimToken`, `Acquire`, `Finish`, `Reschedule`, `Defer`, `SentSince` | **mostly generic**, except `SentSince` and paused applications |
| Job payload and errors | `outbound.go` | `Payload`, `Job`, `Permanent(err)` / `IsPermanent()`, `failureReason` | error classification is generic; payload is specific |
| Send logic | `worker.go` | exponential backoff with equal jitter, max attempts, permanent-vs-transient, rate-limit reserve, attempt rows | backoff and retry policy **generic**; rate limits and channel switch specific |
| How jobs reach the worker | `dispatcher.go`, `poll.go`, `dispatch/natsjs` | `Dispatcher` port with `PollDispatcher` and a NATS JetStream dispatcher using the lease token handshake | **generic** |
| Event relay | `events.go`, `EventOutbox` + `EventSink` | outcome events written in the same tx as the change; ordered per aggregate; publish tries; parked events; prune | **generic** |
| Channels | `channel/{mail,webpush,logging}` | per-application sender adapters over `go.ralvarez.dev/email` and `webpush` | specific |
| Console, catalog, sender book, domain check | `console_*.go`, `catalog.go`, `sender.go`, `domaincheck.go` | operator UI backend, per-app sender identity | specific (service) |
| Transports | `transport/{connect,grpc,serviceauth}` | RPC surface, authentication by application | service only |
| Storage | `postgres/` + `db/migrations/00001–00010` | tables `deliveries`, `outbox`, `event_outbox`, attempts, console tables | mixed |

Two facts matter for the design:

1. **There are two different outboxes in one service**, as ADR 0003 already says. The *Queue*
   is "work to be done, claimed under a lease, retried with backoff". The *Relay* is "facts to
   announce, written in the caller's transaction, published at least once, in order per
   aggregate". They have different tables (`outbox`, `event_outbox`), different guarantees
   (order does not matter vs. order per aggregate matters) and different failure modes
   (retry then dead-letter vs. park until an operator fixes the sink).
2. **The notifier's job queue is not a transactional outbox in the usual sense.** A caller
   does not write the job in its own transaction: it calls the notifier over RPC, and the
   notifier writes `deliveries` + `outbox` atomically in *its* database. Idempotency is
   `(application, idempotency_key)`. The classic "write the event in my own tx" outbox is the
   `event_outbox` half, and it is what the `auditbus` copies and identity's events need.

The same pattern also exists twice more: `finance-platform-bus/backend/internal/auditbus`
and `ralvagym-bus/backend/internal/auditbus` (~1.5k lines each: `Recorder`, `Relay`, `Backoff`,
`audit_outbox` table with `event_id`, `payload`, `attempts`, `next_attempt_at`).

## 2. Three libraries, not one

"Notifier as a library" is three separable things. Mixing them is the main design risk
(ADR 0003 names it).

```
                 ┌─────────────────────────────────────────────┐
 consumers  ───▶ │ notifier   (library)                        │  email + push delivery model,
 (identity,      │  Notifier.Send(ctx, Notification)           │  channels, templates-free,
  finance, ...)  │  channel adapters, rate limits, attempts    │  per-application sender
                 └───────────────┬─────────────────────────────┘
                                 │ uses
                 ┌───────────────▼─────────────────────────────┐
                 │ outbox     (library)                        │  Queue + Relay ports,
                 │  Queue: claim / lease / retry / finish      │  postgres + memory adapters,
                 │  Relay: append in tx / ordered publish      │  conformance suite
                 └───────────────┬─────────────────────────────┘
                                 │ uses
                 ┌───────────────▼─────────────────────────────┐
                 │ pgkit      (exists)                         │  Transactor, ContextDB, migrate
                 └─────────────────────────────────────────────┘

 notifier-service (deployable): notifier + transports + console + serviceauth + NATS dispatch
```

- **`outbox`** knows nothing about email. It is the answer to the owner's question "how would
  an outbox library look". Section 3.
- **`notifier`** is the *delivery domain*: a `Notification` goes in, channels send it,
  outcomes are recorded. It is generic across **applications** (it already is: `application`
  is a first-class field), not across *transports of work*. Making it more generic than
  "email and push to a recipient" has no second consumer; do not. Section 4.
- **`notifier-service`** shrinks to a composition root: the RPC transports, the operator
  console, `serviceauth`, and the NATS dispatcher. Section 5.

Kit rule from `AGENTS.md`: *extend a kit only when a second consumer imports it*. Consumers
that exist today: `notifier-service` (both halves), the two `auditbus` copies (Relay),
identity's planned events (Relay). So the **Relay** meets the rule now; the **Queue** has one
consumer (the notifier) and stays specified-but-deferred, exactly as ADR 0003 decided. This
design keeps that order and adds only the in-process embedding of `notifier`, which is the
new requirement.

## 3. The `outbox` library

Module `go.ralvarez.dev/outbox`. Root package: ports and logic, **no third-party imports**
(like `ratelimit` and `tick`). Adapters are sibling packages. Layout:

```
outbox/
  doc.go
  relay.go          // Relay: ports Store/Sink + Run loop (ADR 0003 decision 3)
  backoff.go        // Backoff(attempts, base, max, rand) – the one copy of jitter
  errors.go         // Permanent(err), IsPermanent(err), ErrNotInTx
  tx.go             // Transactor port (ADR 0006), driver-free
  queue.go          // Queue port – specified now, shipped in a later release
  postgres/         // pgx adapter, embedded migrations, table name as config
  memory/           // in-memory adapter (Transactor is a pass-through, documented)
  storetest/        // conformance suite both adapters run
  outboxtest/       // helpers for consumers' tests (like identitytest)
```

### 3.1 Relay (ships first)

For facts announced after a state change. Taken from `event_outbox`, `EventOutbox`,
`EventRelay`, and the `auditbus.Relay`, generalised by removing notifier vocabulary.

```go
// Event is one fact to announce. The kit never interprets Payload.
type Event struct {
    OccurredAt  time.Time
    ID          string // UUID v7; consumers dedupe on it
    Type        string // routing token; the kit treats it as opaque
    AggregateID string // events of one aggregate are published in order
    Payload     []byte // already encoded by the caller; ids and short codes, never secrets
    Tries       int
}

// Store is what the relay reads and settles. Append is not here: see Writer.
type Store interface {
    Claim(ctx context.Context, now time.Time, limit int, lease time.Duration) ([]Event, error)
    MarkPublished(ctx context.Context, id string, now time.Time) error
    Reschedule(ctx context.Context, id string, next time.Time) error
    Park(ctx context.Context, id string, at time.Time, reason string) error
    Parked(ctx context.Context, limit int) ([]ParkedEvent, error)
    RetryParked(ctx context.Context, id string, now time.Time) (bool, error)
    Backlog(ctx context.Context) (Backlog, error)
    Prune(ctx context.Context, before time.Time, limit int) (int, error)
}

// Writer appends in the caller's transaction. It fails with ErrNotInTx when ctx
// carries no transaction, so a mis-wired caller is loud, not silently non-atomic.
type Writer interface {
    Append(ctx context.Context, events ...Event) error
}

// Sink publishes one event and returns once the broker acknowledged it. An error
// wrapping outbox.Permanent is parked after ParkAfter tries instead of retried forever.
type Sink interface {
    Publish(ctx context.Context, e Event) error
}
```

`Relay` is `NewRelay(store Store, sink Sink, cfg RelayConfig)` with `Run(ctx)` and
`Pass(ctx) (RelayPass, error)`. `RelayConfig` keeps what the notifier's `EventRelayConfig`
already has: `Logger`, `Now`, `Rand`, `OnPass`, `Batch` (100), `Lease` (1 min), `Retention`
(7 days), `PruneEvery` (1 h), plus the notifier's constants `eventParkAfter` = 3,
backoff 1 s to 1 min and `maxFailureReason` = 1024 as exported options.

Guarantees, all of which the conformance suite asserts:

- **At least once.** The sink and consumers dedupe on `Event.ID`.
- **Ordered per aggregate.** `Claim` skips an event while an earlier unpublished event of the
  same aggregate exists. A parked event still blocks its aggregate (as in migration 00010):
  later events wait for the operator instead of overtaking.
- **Atomic with the state change.** `Append` joins the ambient transaction; the event exists
  if and only if the change committed.
- **Leases.** `FOR UPDATE SKIP LOCKED`, lease pushes `next_attempt_at` out; several relays are
  safe.

Mapping from what exists, so adopting it changes no stored data (ADR 0003 decision 5, "the
port is the contract, not the schema"):

| Kit concept | notifier `event_outbox` | `auditbus` `audit_outbox` |
|---|---|---|
| `ID` | `event_id` | `event_id` |
| `Type` | `kind` | n/a (single type) |
| `AggregateID` | `aggregate_id` | n/a (global order) |
| `Payload` | typed columns (`application`, `channel`, `reason`, ...) | `payload` |
| tries | `publish_tries` | `attempts` |

The notifier keeps typed columns: its `postgres` adapter implements `Store` on its own table
and encodes the payload from them. The kit's own `outbox/postgres` ships a fresh table
(`outbox_events`) for new consumers such as identity, with its own embedded migrations and
version table, following [ADR 0001](../adr/0001-feature-modules-own-slice-ports-and-migrations.md).

### 3.2 Transaction (ADR 0006, accepted)

The kit declares the driver-free port and imports no driver in its root:

```go
type Transactor interface {
    WithinTx(ctx context.Context, fn func(ctx context.Context) error) error
}
```

`outbox/postgres.Writer.Append` builds its queries over `pgkit.ContextDB`, which already
exists (`libraries/go/pgkit/ctxtx.go`: `Transactor`, `ContextDB`, `WithTx`). A consumer wires
one `pgkit.Transactor`, passes it to its use cases and to the kit, and an `Append` made inside
`WithinTx` commits or rolls back with the rest. `outbox/memory` implements `Transactor` as a
pass-through and documents that it does not roll back; rollback is asserted in the Postgres
conformance case.

### 3.3 Queue (specified now, shipped later)

For work to be done. It is the notifier's `Outbox` without delivery vocabulary:

```go
type Job struct {
    ID       string
    Topic    string // the lane: "email", "push"; the kit routes claims by it
    Payload  []byte
    Attempts int
    Token    string // lease token; empty once acquired
}

type Queue interface {
    Claim(ctx context.Context, now time.Time, topic string, limit int, lease time.Duration) ([]Job, error)
    Acquire(ctx context.Context, id, token string, now time.Time, lease time.Duration) (Job, bool, error)
    Finish(ctx context.Context, id string, attempts int, rec Record) error
    Reschedule(ctx context.Context, id string, attempts int, next time.Time, rec Record) error
    Defer(ctx context.Context, id string, next time.Time) error
}
```

- `Claim` + `Acquire` keep the **lease token handshake** from migration 00006. It is what lets
  a poller and a broker share one claim path and what stops a duplicate message from starting
  a second send. It is the most expensive thing the notifier learned; do not rediscover it.
- `Record` replaces the notifier's `Attempt` (start time, short reason, duration). Writing
  the attempt row in the same transaction as the outcome stays a contract of `Finish` and
  `Reschedule`.
- `Dispatcher` and `JobHandler` (`dispatcher.go`) move as they are: a polling dispatcher in
  the kit, the NATS one in a sibling `outbox/natsjs` (it would import `natskit`, so it must
  not be in the root).
- `Retry` policy (`MaxAttempts`, `BaseBackoff`, `MaxBackoff`, equal jitter, permanent errors
  never retried) becomes one `outbox.Retry` struct. The `Worker.backoff` / `jitter` code
  moves verbatim; today it is written twice (notifier worker and `auditbus.Backoff`).
- **Not in the kit:** `SentSince`, rate limits, paused applications and `application_queue_state`.
  Those are delivery policy. The notifier wraps the generic queue with a `Gate` decorator
  (`Claim` filters paused applications; `Handle` defers over-limit jobs). Nothing that only
  the notifier uses goes into the kit.
- ADR 0003 asks to compare River before extracting the Queue. That comparison is a
  precondition of this section, not part of the Relay release.

### 3.4 What the kit explicitly does not do

No broker client (the Sink and `natsjs` adapter are the seam), no schema for payloads, no
scheduler for cron-style work, no exactly-once claim (at-least-once plus idempotent
consumers is the contract), and no cross-database transactions.

## 4. The `notifier` library

Module `go.ralvarez.dev/notifier`: the existing `notifier/` package minus everything that is
about being a *server*. What a consumer imports:

```go
n, err := notifier.New(notifier.Deps{
    Repository: postgres.NewRepository(db),   // deliveries + job queue, one tx
    Email:      mail.New(...),                // EmailSender port
    Push:       webpush.New(...),             // PushSender port
    Transactor: tx,                           // optional; see 4.2
})

d, err := n.Send(ctx, notifier.Send{
    Application: "finance", IdempotencyKey: "welcome:"+userID,
    Email: &notifier.Email{To: addr, Subject: s, Body: b},
})
```

### 4.1 Two embedding modes

| Mode | When | How it behaves |
|---|---|---|
| **Remote** (exists) | other services, other databases | `notifierclient` calls `notifier-service` over RPC; accepted `queued`, delivered by the service. Unchanged. |
| **Embedded** (new) | an app that wants durable mail without a second service | the app imports `notifier`, runs the `Worker` in-process (or a sidecar process on the same code) against **its own database**. |

The embedded mode is where the library pays for itself: in embedded mode `Send` can join the
caller's transaction, which the RPC mode can never do. That is the property that fixes
identity's in-memory `asyncQueue`.

### 4.2 What changes in the package

1. **`Repository.Enqueue` joins the ambient transaction** when `Deps.Transactor` is set
   (ADR 0006 mechanism). Without it the behaviour is as today: its own transaction.
2. **Idempotency stays `(application, key)`.** In embedded mode `application` is the host
   app's name, set once in `Deps`. A repeat key returns the first delivery.
3. **Extract the Queue and Relay onto `outbox`** (sections 3.1 and 3.3). The notifier's
   `Outbox` port becomes the kit's `Queue` plus a `Gate`; `EventOutbox`/`EventSink` become
   the kit's `Store`/`Sink`. Public names in `notifier` stay as thin aliases for one minor
   release (house rule: additive only), then are removed.
4. **Move out of the library, into the service:** `console_*.go`, `catalog.go`, `sender.go`
   (sender book and domain checks), `export.go`, `health*`, `transport/*`, `dispatch/natsjs`.
   The library keeps the model, ports, `Worker`, `PollDispatcher`, retention, `memory/`,
   `postgres/` (+ its migrations, embedded), and `channel/*`.
5. **A `notifiertest` package**, like `identitytest.NewTestService`: a `Notifier` over the
   in-memory adapters with a recording `EmailSender` and `PushSender`, so a consumer's tests
   need no database and no service.
6. **Schema ownership.** The library ships its migrations in its own goose version table
   (ADR 0001), so an embedding app applies them next to its own. `notifier-service` keeps
   running the same files, so the deployed schema does not change.

### 4.3 Should it be "more generic"?

The question deserves a direct answer. Three levels of generality were considered:

| Option | What it means | Verdict |
|---|---|---|
| **A. Delivery for email + push** (as today) | channels are `email` and `push`; `Channel` is a closed set | **Recommended.** No second consumer asks for more. |
| **B. Pluggable channels** | `Channel` becomes an open string; a `Sender` registry; payload is opaque bytes | Cheap *later*: the worker already switches on `p.Channel` in one place (`worker.go` `send`). Do it when SMS or Telegram is a real requirement. |
| **C. A general job runner** | any handler, any payload | That is the `outbox` Queue (section 3.3), not the notifier. If a non-notification use appears, it uses the kit directly. |

So: `notifier` stays a delivery domain. Generality lives one layer down, in `outbox`.

### 4.4 Templates and preferences

Not in the library. `AGENTS.md` of the service is explicit: *deciding whether to notify
(rules, preferences, the sent-reminder record) stays in the owning application*, and
*the caller supplies the recipient*. Templating is the caller's too: today `Payload` carries
rendered `Subject`/`Body`. An optional `Renderer` port is possible later, but it has no
consumer; leave it out.

## 5. What `notifier-service` becomes

A composition root plus what only a deployable has:

- `cmd/notifier-server`, `internal/bootstrap`, `internal/config`, `internal/conformance`.
- Transports `connect`, `grpc`, `serviceauth`; the console and sender book; `natsjs` dispatch.
- It imports `go.ralvarez.dev/notifier` and `go.ralvarez.dev/outbox`. Its database and its
  API do not change; the proto contract in `contracts` is untouched.

`notifierclient` is unaffected: it is the remote-mode client and keeps satisfying
`email.Mailer`.

## 6. Identity's adoption (the original motivation)

Two independent uses, both optional for identity:

1. **Events (Relay).** `identity` appends "user registered", "login failed", "account
   deleted" via `outbox.Writer` inside `Deps.Transactor.WithinTx`. A `Sink` publishes to NATS
   through `natskit`. This is the plan in ADR 0003 decision 6 and ADR 0006 decision 6.
2. **Durable mail (replaces `asyncQueue` for the `mail` lane).** `identity.Deps.Mailer` is
   already an `email.Mailer` (`deps.go`, `service.go`). Two options:
   - *Remote:* give `Deps.Mailer` a `notifierclient.Client`. Zero identity changes; the
     notifier queues and retries. Cost: no atomicity with the user row, so a rolled-back
     registration may still send a mail (already the behaviour today).
   - *Embedded:* an `email.Mailer` adapter backed by `notifier.Send`, whose `Send` joins the
     ambient transaction. A rolled-back registration then sends nothing. Needs
     `Deps.Transactor`.
   The `recheck` lane (password re-check after login) is not a notification: it stays on
   `asyncQueue` or moves to the Queue when that ships.
   The adapter belongs in `notifier` (or a `notifier/emailadapter` sub-package), not in
   identity, so identity keeps importing nothing from the notifier.

Backlog item "Decide the durability of asynchronous work" closes with option 1 for events
and the remote `Mailer` as the default for mail, with the embedded path available.

## 7. Delivery order

Each step is one release, additive, TDD, with the previous one green.

| # | Step | Gate to start | Result |
|---|---|---|---|
| 0 | Accept [ADR 0003](../adr/0003-shared-outbox-kit.md) (add this design's refinements via a new ADR, not by editing the proposed body if it is accepted first) and compare River for the Queue | owner decision | scope fixed |
| 1 | `outbox` v0.1.0: `Relay`, `Backoff`, `Permanent`, `Transactor`, `memory`, `storetest`; `postgres` with its migration | ADR 0006 mechanism in `pgkit` (exists) | Relay usable by new consumers |
| 2 | `notifier-service` adopts the Relay with **no schema change** (its `postgres` implements `Store` on `event_outbox`); delete `EventRelay` | step 1 | one copy of ordering/park/backoff |
| 3 | `identity`: `Deps.Transactor` + `Writer`; first event published | step 1, a consumer naming the need for events | closes backlog item A3b |
| 4 | `auditbus` in `finance-platform-bus` and `ralvagym-bus` move to the kit | "when next touched" (ADR 0003) | 2 copies removed |
| 5 | `outbox` Queue + `PollDispatcher` + `natsjs`, after the River comparison | step 2 stable | job queue shared |
| 6 | Split `notifier` library out of the service (4.2 items 4–6), `notifiertest` | step 5 | **notifier is a library** |
| 7 | Embedded `Mailer` adapter and identity wiring (section 6, option 2) | step 6 and step 3 | durable, atomic mail |

The owner's immediate ask ("notifier as a library") lands at step 6. Steps 1–4 are useful on
their own and do not depend on it, so the order can stop at any row without leaving
duplicated work.

Module path and version: `go.ralvarez.dev/outbox` and `go.ralvarez.dev/notifier` per the
migrated ecosystem. Both are new modules, so `v0.x` until the API has had one consumer wave;
the `/v3` question in ADR 0005 does not apply to them.

## 8. Risks

- **Separating delivery policy from the generic queue** (ADR 0003's named risk): `SentSince`,
  pause and rate-limit deferral are woven into `ClaimOutbox` (the `application_queue_state`
  join) and `Worker.reserve`. — Keep the SQL in the notifier's adapter and expose the kit's
  `Claim` through a `Gate`; the conformance suite for the kit must not mention applications.
- **Two outboxes read as one.** The Queue and the Relay have different ordering and failure
  semantics. — Two ports, two tables, two conformance suites; one shared `Backoff`/`Permanent`.
- **Implicit transactions** (ADR 0006): a forgotten `WithinTx` makes writes non-atomic. —
  `Writer.Append` returns `ErrNotInTx`; Postgres conformance case asserts rollback.
- **Embedded mode multiplies databases.** Each embedding app owns `deliveries` and `outbox`
  tables; there is no central view of deliveries or one console. — Acceptable for the
  apps that choose it; the console stays a feature of `notifier-service`. Document the
  choice per app rather than defaulting to embedded.
- **Rate limits are per process in embedded mode.** The notifier already documents an
  overshoot of `(replicas-1) × concurrency` per window. — Keep it documented; do not
  promise a ledger.
- **Deployed schema.** Moving migrations into the library must not renumber them.
  — The library ships `00001–00010` unchanged under the same goose table; a test migrates a
  copy of the deployed schema and asserts no diff.
- **Wire compatibility.** `OutcomeEvent` subjects and the `notifier.events.v1` proto are
  consumed today. — The Relay carries an opaque payload; the notifier's `Sink` keeps the
  encoding, so nothing on the wire changes.
- **Scope creep into a job framework.** — Kit rule: extend only on a second consumer;
  reject features that only the notifier needs.

## 9. Decisions needed from the owner

1. Confirm the three-way split (`outbox`, `notifier`, `notifier-service`) and that **A. email
   + push** is the generality of `notifier` for now.
2. Confirm that the Relay ships first and the Queue waits for the River comparison, as
   ADR 0003 says, rather than extracting both together.
3. Embedded mode: offered per app, not the default. Identity's mail stays on the remote
   `Mailer` until step 7.
4. Where the design lives once accepted: a new ADR (0005 only covers publication) that
   supersedes the scope lines of ADR 0003, or acceptance of ADR 0003 with this design as
   its plan.

## Evidence

Read for this design, all on 2026-10-31:

- `projects/ralvarez/notifier-service`: `AGENTS.md`; `notifier/{ports,worker,dispatcher,poll,events,outbound,delivery,attempt,sender}.go`;
  `db/migrations/00002,00006,00007,00010`; `notifier/postgres/db/queries/outbox.sql`;
  `docs/designs/2026-10-17-dispatcher-and-nats.md`.
- `libraries/go/notifierclient` (`doc.go`, `client.go`), `libraries/go/pgkit/ctxtx.go`,
  `libraries/go/email/email.go`.
- `projects/finance/finance-platform-bus/backend/internal/auditbus/relay.go` (the
  `ralvagym-bus` copy has the same file set, not diffed line by line).
- `identity`: `async.go`, `deps.go`, `service.go`, ADR 0003 and ADR 0006, backlog.

Not read: `notifier/postgres` adapter bodies, `console_*.go`, `dispatch/natsjs`, the
`auditbus` Postgres adapters. The mapping in 3.1 and the "moves out" list in 4.2 should be
checked against them before step 1.

## Implementation notes (2026-11-01, `libraries/go/outbox`)

The Relay shipped in `libraries/go/outbox` (commits `d68e980`..`74f517b`, untagged). Where it
departs from section 3:

- **`memory` is transactional.** `WithinTx` stages appends and drops them on error, so rollback
  and `ErrNotInTx` are asserted for both adapters, not only Postgres.
- **The table name is not configurable.** `outbox/postgres` owns `outbox_events`; a consumer
  with its own table (the notifier) implements `Store`/`Writer` and runs `storetest`.
- **`Event.ID` is text**, not `uuid`, so the memory and Postgres adapters accept the same ids.
- **A transient failure reschedules only the failed event.** The rest of the batch keeps its
  lease (they were not tried, so they are not charged a try). The notifier's relay reschedules
  all of them; adopting the kit changes that.
- **The root imports `go.ralvarez.dev/tick`** (stdlib only) for `Run`; no other module.
- **Ordering across concurrent appends** is by insert `seq`; callers must serialize appends
  for one aggregate (documented in `outbox/postgres`).
- **Not built:** `outboxtest` (the `memory` adapter covers consumers' tests), the Queue, `natsjs`.
- **River comparison done** ([2026-11-01](2026-11-01-river-vs-own-queue.md)): the recommendation is to leave the queue in the
  notifier (one consumer), so step 6 does not wait for step 5.

### Update 2026-11-01 (later the same day)

- `outbox` gained `Delay`/`Jitter`, `Relay.Prune`, a drain-on-full-batch `Run` (v0.2.0) and then the **Queue** (commit
  `cb8c20e`, not yet tagged): `Job`, `Queue`, `Producer`, `Worker`, `PollDispatcher`, `memory.Queue`, `postgres.Queue`
  (`outbox_jobs`, `outbox_job_attempts`) and `storetest.RunQueue`. Owner's choice over the River note's recommendation.
- `libraries/go/notifier` exists (commits `fa9afa0`, `bd76cdc`, unreleased): the whole `notifier/` package, `postgres`,
  `memory`, `channel`, `health` and the migrations, plus `notifiertest`. Deviation from 4.2 item 4: the console, sender
  book, domain checks, export and health moved with it, not to the service, because they share a package and one store
  type with the worker. The goose table name `notifier_service_schema_version` is kept. Steps 5 and 6 of section 7 are
  therefore built, step 7 (the embedded `Mailer` for identity) is not.
- Not done: the notifier does not yet use the kit's `Queue`; `notifier-service` consumes the library only through a local
  `replace` until the library is published.
