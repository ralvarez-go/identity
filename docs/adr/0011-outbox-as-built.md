---
adr: 11
status: accepted
date: 2026-11-01
project: global
---

# The outbox kit as built: Relay and Queue, and where it departs from ADR 0003

## Context

[ADR 0003](0003-shared-outbox-kit.md) (proposed) chose one outbox kit with a port first, the Relay before the Queue, and left
several details open. The module now exists: `go.ralvarez.dev/outbox` v0.1.0 to v0.3.0 (private `ralvarez-go/outbox`), built from
the notifier's code and tests, with the notifier's event relay already running on it. Building it settled questions the ADR left
open and changed two of its choices. [ADR 0006](0006-transaction-port-for-use-cases.md) (accepted) supplied the transaction port.
This record states what shipped, so that 0003 can be accepted as refined, instead of editing its body.

The design is [outbox and notifier as libraries](../designs/2026-10-31-outbox-and-notifier-libraries.md); the Queue question is
[River or our own Queue](../designs/2026-11-01-river-vs-own-queue.md).

## Options considered

- **A. Accept 0003 as written and record the differences in change notes.** The ADR would then say the Queue is deferred while a
  Queue is shipped, and a reader of the ADR alone would be misled.
- **B. Rewrite the body of 0003.** It is still `proposed`, so it can be edited, but the reasoning it records (why the Relay came
  first, why River was to be compared) is worth keeping next to what actually happened.
- **C. A new record that accepts 0003 as refined by what shipped.** Keeps both texts honest. Chosen.

## Decision

Accept [ADR 0003](0003-shared-outbox-kit.md) as refined by the following, all in the released module.

1. **Both halves ship.** The Relay (v0.1.0) and the Queue (v0.3.0). The Queue was extracted before a second consumer existed, at the
   owner's request and against the recommendation of the River comparison, which was to leave it in the notifier. The kit rule
   ("extend a kit only when a second consumer imports it") is therefore knowingly waived for the Queue, which has no consumer yet.
   River remains the likelier choice for a consumer that wants a plain background-job queue.
2. **The root imports the standard library and `go.ralvarez.dev/tick`** (itself standard-library only), for the poll loops in
   `Relay.Run` and `PollDispatcher.Run`. No driver and no other module. Adapters are sibling packages.
3. **The kit's tables are fixed**, not configurable: `outbox_events`, `outbox_jobs` and `outbox_job_attempts`, applied from embedded
   goose migrations with their own version table `outbox_schema_version` (ADR 0001). A consumer with its own tables implements the
   ports on them and runs the shared conformance suites (`storetest.Run`, `storetest.RunQueue`); this is how the notifier adopts
   the Relay with no schema change. Decision 4 of 0003 ("table name as configuration") is dropped until a consumer asks.
4. **Identifiers are text**, not `uuid`, so the in-memory and Postgres adapters accept the same ids. The kit mints UUID v7 ids with
   `NewEvent`.
5. **The in-memory adapter is transactional.** `WithinTx` stages writes and applies them on success, and a `Store` and a `Queue` can
   share one transaction, so rollback and `ErrNotInTx` are asserted for both adapters.
6. **Failure handling.** A transient publish failure reschedules only the failed event, with exponential backoff and equal jitter
   (`Delay`, `Jitter`, `Backoff`); the rest of the batch keeps its lease and is not charged a try. A failure wrapping `Permanent`
   is retried at the normal backoff until `ParkAfter` (3) tries and then parked; a parked event still blocks its aggregate until an
   operator retries it. In the Queue, a permanent error or the last attempt fails the job, and `DeferUntil` puts a job off without
   spending an attempt (how a caller applies a rate limit).
7. **Ordering is by insert sequence** within an aggregate. A caller that can append for one aggregate from concurrent transactions
   must serialize them (a row lock), as it must to keep its own state consistent.
8. **Delivery is at least once** for events; sinks and consumers dedupe on the event id. A claim stamps a lease token that `Acquire`
   consumes, so a redelivered broker message cannot start a second run of a job.
9. **Adoption.** Done: the notifier's event relay (`notifier-service` `d068628`). Open: the notifier's job queue onto `outbox.Queue`
   (it joins `deliveries` and `application_queue_state`, so it implements `Queue` on its own tables); the two `auditbus` packages when
   next touched; identity as the first new consumer, through an optional `Deps.Transactor` and an `outbox.Writer`.

On acceptance, the status line of ADR 0003 becomes `accepted` and its body is left as written.

## Consequences

- One tested implementation of leases, ordering, parking and backoff, with a conformance suite any adapter can run.
- The Queue is unproven by a consumer. Until the notifier moves onto it, its shape can still change, and moving the notifier changes
  the notifier library's `Outbox` port; both modules stay `v0.x`.
- Consumers pay for the module graph of the `postgres` adapter (`pgx`, `pgkit`) only if they import that package.
- Revisit the fixed table names when a second consumer wants its own, and River when a consumer needs a generic job queue.
