---
status: accepted
project: identity
date: 2026-11-21
related:
  - backlog/pending/rf8t26-decide-whether-audit-is-one-recorder-for-every-app.md
  - ../lib/docs/designs/2026-11-13-estate-surfaces-plan.md
---

# Audit ownership

## The question

Three pipelines turn `identityauth.AuditEvent` into `ralvarezdev.app.audit.v1` and hand it to
`lib/outbox`:

| Copy | Non-test lines | Notes |
| --- | --- | --- |
| an internal audit bus in a consumer app | 1,394 | mapper with a detail allow-list, sqlc store, NATS sink, metrics |
| an internal audit bus in a consumer app | 989 | same shape; `diff` differs in a doc example, the SQL and the tests |
| a consumer's identity audit packages | two copies of one shape | the authoritative service trail; unification is `g7a2bn` |

The app items (consumer backlog items) record "stays until next touched", which is a
deferral, not a decision.

## The constraint that decides it

The framework rule: `identity/v3`, `identity/gin` and `identity/otel` import no `contracts`,
`connect`, `grpc` or client. A naive `identity/audit` that maps the event to
`ralvarezdev.app.audit.v1` breaks that rule, because the contract is a published wire type, not
domain.

## Options

1. **`identity/audit` with a mapper seam.** The module owns the `Recorder`, the `Store` port, the
   outbox relay wiring, the NATS sink and the metrics. It takes an app-supplied
   `Mapper(identityauth.AuditEvent) (id string, payload []byte, err error)`, so the framework never
   imports the contract, and each app keeps its mapper (with the detail allow-list) and its sqlc
   store. Removes roughly 60% of each copy.
2. **`lib/audit` importing `contracts`.** One full recorder, both apps import it, nothing duplicated.
   Costs the first `lib` → `contracts` dependency, and puts an app-facing event contract in the
   plumbing repository.
3. **Defer until `g7a2bn` closes, then extract once**, with option 1 as the target shape.

## Decision

Option 3, then option 1. The extraction should follow the unification of
`identity/{audit,appaudit}` (a consumer backlog item): extracting now would copy two implementations that
are still being merged, and the merge is the moment the shared shape is known. The cost of waiting is
bounded — duplication, no behavioural risk — and the two app copies are stable and tested.

## What happens next

- New item: `identity/audit` — the recorder with the mapper seam, the `Store` port, the relay, the
  sink and the metrics; blocked by `g7a2bn`.
- Two consumer backlog items stay open, blocked on that item, and point here instead of
  carrying their own deferral.
- `lib/outbox` stays the relay engine; no `lib` → `contracts` dependency is introduced.
