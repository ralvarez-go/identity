---
status: draft
project: global
date: 2026-11-01
related: [ideas/2026-11-01-audit-kit.md, reviews/2026-11-01-reuse-audit.md, adr/0003-shared-outbox-kit.md, adr/0011-outbox-as-built.md, ideas/2026-10-26-kit-strategy.md]
---

# `audit` kit: extraction and adoption plan

## Scope

In: stop maintaining two (soon three) implementations of the same durable fact trail. finance
(`internal/auditbus`, 1,318 LOC) and ralvagym (989, **60 % identical by normalised line**) each
write an event in the caller's transaction, publish it to NATS at-least-once and in order per
aggregate, retry, park and count it; identity-service has a third, larger one and the notifier a
relay. The shape and the open questions are [the audit idea](../ideas/2026-11-01-audit-kit.md);
this plan orders the work.

Out: the event catalogs, the payloads, the subjects and NATS permissions of each app, the console
pages, retention policy, and identity-service's own audit slice (it is the authoritative,
attributed, append-only trail with RLS; this plan does not touch it).

## Ground rules

- **Decide the shape first** (phase 0). Everything else is mechanical, but the two shapes are not
  interchangeable: a package inside `outbox` reuses `Relay` and keeps one outbox; a module
  `go.ralvarez.dev/audit` makes the trail a capability with its own anatomy.
- The trail is compliance-facing: the payload stays opaque, is never logged, and the kit never
  decides what is personal data. A test asserts the payload does not reach the logger.
- Ordering is per aggregate and is the contract. At-least-once, never exactly-once; the consumer
  dedupes on the event id.
- Each migration is one commit in one repo; the deployed migration (if the schema moves at all) is
  forward-only and rehearsed on a copy first.
- `identity`'s audit and the notifier's relay must keep working untouched while this lands.

## Phases

### Phase 0 — decide the shape and the ownership (blocked on the owner)

Read both packages side by side and write the split table (the idea has a first draft):

- Shape: package in `outbox` (`outbox/audit`) vs module `go.ralvarez.dev/audit`. Recorded as an
  ADR if it changes the outbox contract (`adr/0011-outbox-as-built.md` is the current record of
  what `outbox` is; a new ADR would follow it).
- Schema: does the kit ship the table (a goose migration like `pgkit/idempotency`) or only the
  ports, with each app keeping its deployed table?
- Event contract: `contracts` protos, or opaque bytes (today's shape)?
- Retention: `Prune` only, or partitioning/Timescale for finance?

Outcome: the four answers and the ADR (if needed). No code.

### Phase 1 — extract from finance (the reference)

finance's copy is the richer one (NATS sink, parked retry, metrics, prune). Port it behind ports,
with the tests it already has:

- `Recorder` writes in the caller's transaction; a test proves a rollback leaves no event.
- `Relay` publishes in order per aggregate (a test with two interleaved aggregates and one failing
  publish), retries with backoff, parks after N attempts, and `Retry`/`Prune` behave.
- Metrics: published, failed, parked, lag, batch size.
- No payload in any log line (test with a marker payload).

Outcome: the package builds and its suite is green in the kit's repo, with the schema decision of
phase 0 applied.

### Phase 2 — migrate finance

One commit: `internal/auditbus` deleted (1,318), `bootstrap` wires the kit, `go.mod` gains the
dependency, the console page and the metric names unchanged.

Gate: the audit rows land in the same table, the console lists them, `finance_audit_*` series are
identical, and the parked-event path is exercised on the local stack (kill the broker, publish,
restart).

### Phase 3 — migrate ralvagym

Same steps with its 989 LOC, including the bus wiring that came in on 2026-11-01 (`7877a8b`, off by
default). Gate: `task test`, the local stack publishes, and the copy is gone in the same commit.

### Phase 4 — identity-service: adopt the relay or record why not

identity-service keeps its audit slice. The row is only about the **relay**: if identity's `audit`
can use the kit's relay without changing its append-only grant, RLS or attribution, it loses a
copy; if it cannot, record the reason in the idea so the next reader does not reopen it.

### Phase 5 — notifier's event relay (optional)

The notifier publishes outcome events with its own relay on `outbox`. If phase 0 chose the
`outbox` package, this is a deletion; if it chose a module, evaluate and record.

## Exit criteria

- [ ] One implementation of the trail; finance and ralvagym carry zero `internal/auditbus`.
- [ ] The ordering test, the rollback test and the "no payload in logs" test exist in the kit and
      run in CI.
- [ ] Metric names and table shapes unchanged in both apps; dashboards untouched.
- [ ] The parked-event path demonstrated in one app on a real broker.
- [ ] identity-service's audit is either migrated or its exclusion is written down in the idea.
- [ ] The row in [the kit strategy](../ideas/2026-10-26-kit-strategy.md) moves to Done and the
      apps' backlog rows close.

## Risks

- **Deployed schema.** Both apps have migrations and data. If the kit owns the table, the migration
  is a second table or a rename, which is a data migration; decide in phase 0, not in phase 2.
- **Silent duplicate delivery.** At-least-once is fine only if consumers dedupe; document the event
  id as the dedupe key before migrating.
- **Ordering regressions** are invisible until an aggregate is read out of order; the test must run
  the relay with concurrency, not sequentially.
- **The audit trail must not become best-effort.** It is not `identityotel`'s `Observer`; if a
  migration makes the write asynchronous, stop.
- **Two apps deleting their bus at once** doubles the blast radius; one repo per commit.
