---
adr: 6
status: accepted
date: 2026-10-28
project: global
---

# A transaction port for use cases that span stores

## Context

Identity's root sequences writes across slices: `Register` creates a user (`user` store), issues a
one-time token (`auth` store) and may assign a role; `DeleteAccount` touches the user, the sessions,
the linked accounts and the trusted devices; a future outbox needs to append the event **in the same
transaction** as the state change (ADR 0003). Today each Postgres adapter holds its own
`*pgxpool.Pool` and its own sqlc `*Queries`, so no transaction can span two stores.

`pgkit.RunInTx(ctx, Beginner, func(pgx.Tx) error)` and `pgkit.RunInSQLTx` exist, but they hand the
driver's transaction to the callback, and the root imports no adapter or driver
(`internal/archtest`). Each adapter's `RunInTx` use is also private to its package (backup codes, user
deletion), so a use case cannot join it. The outbox's `Relay.Append` has the same constraint: its port
may not import `pgx` (ADR 0003).

## Options considered

- **A. A context-carried transaction behind a driver-free port** — `WithinTx(ctx, fn(ctx) error)`; the
  adapter puts the transaction in the context and the stores resolve transaction-or-pool per call
  through a context-aware `DBTX`. The root and the Relay see only a function. Implicit, but one wiring
  change per adapter and no store port grows.
- **B. An explicit unit of work with transaction-bound stores** — the port hands the callback a store
  set bound to the transaction (or every port grows `WithTx`). Explicit, but the domain starts naming a
  bundle of all stores, and every fake and conformance suite grows with it.
- **C. Per-store transactions with the event in the same store** — cheap, but a user event would live in
  the user schema while the user row is written by another store call, which is exactly the split that
  makes an outbox necessary.
- **D. No port; the deployment opens the transaction around the handler** — leaks the transaction to
  every consumer, and the Relay still needs a way to join it without the driver.
- **E. Change data capture (Debezium, logical replication)** — new infrastructure to operate, and it
  announces the state, not the intent; deferred with ADR 0003.

## Decision

Choose **A**, with the transaction ambient *only inside the closure*.

1. `pgkit` owns the mechanism, since it already owns `RunInTx`/`RunInSQLTx`:
   `pgkit.WithTx(ctx, tx)`, `pgkit.TxFromContext(ctx)`, and a `pgkit.Transactor` that implements the
   port over a `Beginner`. `WithinTx` joins the transaction already in the context (nested calls do not
   open savepoints), commits at the outermost call and rolls back on error or panic.
2. A context-aware `DBTX` dispatches each query to the transaction in the context when there is one and
   to the pool otherwise, so every sqlc-generated `Queries` built over it participates with no
   per-method change. Each Postgres adapter builds its queries over it once, in its constructor.
3. The domain port is declared where it is used and names no driver:

   ```go
   type Transactor interface {
       WithinTx(ctx context.Context, fn func(ctx context.Context) error) error
   }
   ```

   identity adds an optional `Deps.Transactor`: without it the use cases run as they do today
   (sequentially) and the Relay refuses to append outside a transaction with a sentinel error. The
   `outbox` kit declares the same shape for its adapters.
4. Rules that make the implicitness safe: the `ctx` handed to `fn` is the only one carrying the
   transaction and must not reach a goroutine (a transaction is bound to one connection); a store call
   outside `WithinTx` runs on the pool, by design; hooks stay outside the transaction unless they
   mutate state; an adapter built over the raw pool opts out, and the Relay's `Append` failing is the
   visible signal that the wiring is wrong.
5. The in-memory adapters (`identitytest`, `outbox/memory`) implement `Transactor` as a pass-through and
   document that they do not roll back; a test that asserts rollback runs against Postgres, and the
   Postgres adapter gets the conformance case.
6. Adoption order: `pgkit` mechanism and tests; identity's adapters, one constructor each; then
   `Deps.Transactor` and the Relay when domain events (A3b) are adopted. No use case changes before that.

## Consequences

- One mechanism for every identity slice, the Relay and any consumer that writes an outbox, with no
  driver in a domain port.
- The transaction is implicit: a forgotten `WithinTx` silently produces non-atomic writes, which is why
  `Append` requires a transaction and fails loudly. The review rule is "the transaction context does not
  leave the closure".
- Every adapter has to be constructed over the context-aware `DBTX`; one built over the raw pool keeps
  working but cannot join a transaction.
- The in-memory `Transactor` does not roll back, so rollback coverage belongs to the Postgres suite.
- Revisit if a second shape appears (a read-only snapshot, or the `database/sql` adapters needing the
  same port): the port stays, the adapter changes. ADR 0003 is accepted after this one.
