---
status: draft
project: global
date: 2026-11-01
related: [adr/0003-shared-outbox-kit.md, designs/2026-10-31-outbox-and-notifier-libraries.md]
---

# River or our own Queue for the notifier's job queue

[ADR 0003](../adr/0003-shared-outbox-kit.md) decision 2 says "compare River before extracting
the Queue", and step 5 of the [outbox design](2026-10-31-outbox-and-notifier-libraries.md)
is gated on it. This is that comparison. It covers the **Queue** only: the Relay (ordered
facts appended in the caller's transaction) shipped in `outbox` v0.1.0 and is not a
candidate for River (see [What River does not cover](#what-river-does-not-cover)).

## Sources and what is unverified

River facts below come from riverqueue.com (docs: getting started, transactional
enqueueing, job retries, migrations; the Pro page) and the GitHub README, read on
2026-11-01. **Not verified:** River's current release, its licence, and how it behaves under
our load. Nothing here was run: no prototype, no benchmark. The notifier facts come from the
code (`notifier/postgres/db/queries/outbox.sql`, `worker.go`, `poll.go`).

## What the notifier's queue is today

It is not a generic queue. `ClaimOutbox` joins `deliveries` (for the application and channel)
and `application_queue_state` (paused applications, and the `*` row that pauses all), stamps a
fresh `lease_token`, and leases with `FOR UPDATE ... SKIP LOCKED`. `AcquireOutbox` swaps that
token for a send lease so a NATS-pushed message and a poller share one claim path and a
duplicate message finds no row. `DeferOutbox` pushes a job out without counting an attempt
(rate limits). `Finish` and `Reschedule` write the attempt row in the same transaction. The
console, dead letters, bulk retry and export all read `deliveries`, not `outbox`.

## What River gives, against what the notifier needs

| Need | River (OSS) | Fit |
|---|---|---|
| Enqueue in the caller's transaction | `InsertTx`; the job is invisible until commit | Yes |
| Complete a job with other writes in one transaction | Transactional job completion | Yes |
| Retry with backoff and jitter | Default `attempts^4` with ±10 % jitter, 25 tries; replaceable by a client `RetryPolicy` or a per-worker `NextRetry` | Yes, with a custom policy to keep our exponential + equal jitter |
| Permanent failure, no retry | Cancel the job from the work function | Yes |
| Defer without spending an attempt (rate limit) | Snooze from the work function | Yes |
| Pause | Queues have a pause state (`river_queue`) | Per queue, not per application |
| Per-application pause and rate limits | Not in OSS. Concurrency limits, sequences and the dead-letter queue are River Pro (paid) | **No.** We would keep our own gate |
| Idempotency `(application, key)` | Unique jobs by args, period, queue and state | Possible; `deliveries` already enforces it, so it adds nothing |
| Push dispatch from NATS with the lease-token handshake | Workers fetch their own jobs (notification plus polling) | **No equivalent.** The NATS dispatcher and `AcquireOutbox` would go away |
| In-memory adapter for tests and `notifiertest` | Postgres required (SQLite is experimental) | **No.** We would write a fake of River's client or use a container |
| Ordered events per aggregate | Not an OSS feature (Pro sequences, by name; semantics not read) | n/a, see below |
| Operator console over our own tables | River UI is a separate app over `river_job` | Our console still needs `deliveries` |

Operationally River adds four tables (`river_job`, `river_leader`, `river_queue`,
`river_migration`), its own migration CLI and version history (the SQL can be exported with
`migrate-get` into goose), a leader-elected maintenance service, and a dependency tree. It is
tested on the three newest Postgres majors, which fits our `postgres:18`.

## Options

| | Meaning | Cost | Result |
|---|---|---|---|
| **A. Extract our Queue into `outbox`** (design 3.3) | `Claim`/`Acquire`/`Finish`/`Reschedule`/`Defer` as a generic port, with a `Gate` for the notifier's policy | Strip the joins to `deliveries` and `application_queue_state` out of the claim; one consumer today | A kit port no second consumer asked for |
| **B. The notifier adopts River** | Delete `Outbox`, `PollDispatcher`, the NATS dispatcher and `ClaimOutbox`; the worker becomes a River worker; keep `deliveries` | Rewrite `worker.go` (277 lines), `poll.go` (168), `dispatch/natsjs` and their tests; migrate in-flight `outbox` rows; keep our own per-application gate and the console reads; lose the in-memory path | Less queue code, a second source of truth next to `deliveries`, and the NATS push path is gone |
| **C. Leave the queue where it is** | The notifier keeps its `Outbox` port and adapters; nothing is extracted or replaced | None now | Revisit when a second job-queue consumer exists |

## Decision

**Owner, 2026-11-01: option A.** The Queue was extracted into `outbox` (commit `cb8c20e`, unreleased) against this
note's recommendation of C. The reasoning that stands: the generic parts (`Job`/`Queue`/`Producer`, `Worker` with
`Retry`, `PollDispatcher`, the token handshake, memory and Postgres adapters, a `RunQueue` conformance suite) carry no
delivery vocabulary, and the notifier's rate limits and pause stay a wrapper (`DeferUntil`, its own `ClaimOutbox`).
What was **not** done: the notifier has not been moved onto the kit's `Queue`; its `Outbox` port is still its own.
River stays the likelier choice for a future consumer that wants a plain background-job queue.

## Recommendation (superseded by the decision above)

**C for now, and do not block the `notifier` library on this.**

1. The house rule is "extend a kit only when a second consumer imports it". The queue has
   exactly one consumer, and its claim is welded to `deliveries` and the per-application gate.
   Extracting it (A) means designing a generic port from a single, non-generic example.
2. River (B) would replace the part of the notifier that works and is tested, to save code
   that is not the maintenance burden, and it would not cover the parts we actually built
   ourselves: the per-application pause and limits, the push handshake, the in-memory adapter.
   Its main benefit, transactional enqueue and completion, is already available to us in the
   embedded mode through `Repository.Enqueue` joining the ambient transaction (design 4.2).
3. If a second consumer appears that needs a plain background-job queue with none of the
   delivery policy (not a notification), **that** is the moment to choose between B for that
   consumer and A. River is the likelier answer for a new, generic need. Our Queue port only
   makes sense if it can be shaped by two real users.

Consequence for the order in design section 7: **step 6 (the `notifier` library) does not
need step 5.** The library takes the notifier's `Outbox` port and Postgres/memory adapters as
they are. The cost, stated honestly: a later move of the queue into the kit (A) or its
replacement (B) would be a breaking change to the library's `Outbox` port, so it must not be
presented as stable until then. Keeping `v0.x` for the library covers it.

## What River does not cover

The Relay: ADR 0003 already says River "covers the queue and not the ordered relay". Events
that must reach a broker once per change, in order per aggregate, with parking and an
operator retry, are what `outbox` ships and the notifier now runs. River is not a substitute
for it in any option above.

## Open points

- Confirm River's licence and current version before any adoption (not read).
- If B is ever pursued: prototype one lane (`email`) behind the existing `Outbox` port, and
  measure claim latency and table growth against `outbox` on the same data, before touching
  the worker.
- The comparison assumes the NATS push dispatch is worth keeping. If it is not, option B gets
  cheaper (one fewer thing to port).

## Risks
- A premature library API — the `Outbox` port ships in a `v0.x` library and changes later — mitigation: say so in its README and changelog, and do not tag `v1`.
- Re-deciding B later from scratch — the second consumer arrives and nobody remembers why — mitigation: this note, linked from ADR 0003's alternatives.
