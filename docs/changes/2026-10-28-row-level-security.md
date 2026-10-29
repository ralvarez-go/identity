---
status: done
project: identity
date: 2026-10-28
related: [designs/2026-10-28-tenant-isolation-threat-model.md, plans/2026-10-28-tenant-isolation-rollout.md, adr/0006-transaction-port-for-use-cases.md]
---

# Row-level security by pool (opt-in)

## Why

Phase A makes the code carry the pool on every call, but a query that forgets it is still a cross-tenant read. Row-level
security makes the database refuse it: [option C](../designs/2026-10-28-tenant-isolation-threat-model.md).

## What changed

- `migrations/rls`: `Enable()` and `Disable()` return the SQL (embedded; not applied by `identity/migrate`, because it
  needs a connecting role that is not the table owner). 18 tables get a `pool_isolation` policy with `USING` and
  `WITH CHECK`. Tables with a pool column compare it to
  `nullif(current_setting('app.pool_id', true), '')::uuid`; the others ask their parent.
- `scope.PoolSetting` and `scope.PoolSettingName`.
- `WithRowLevelSecurity()` on the five Postgres `NewStore`s: the queries go through `pgkit.NewContextDB(pool, scope.PoolSetting)`
  and the transactors through `pgkit.NewTransactor(pool, scope.PoolSetting)`, so the parameter is set, local to the
  transaction, before every statement. Outside a transaction `pgkit` sends the `set_config` and the statement in one
  batch, an implicit transaction and one round trip.

## Deviation from the design

The design proposed copying `pool_id` to every child table (with composite foreign keys) so each policy would be a plain
equality. That is not needed: a policy that asks the parent (`EXISTS (SELECT 1 FROM users u WHERE u.id = user_id)`) is
already filtered, because the subquery runs under the parent's own policy. It adds one primary-key probe per row and
needs no new column, trigger or sqlc change. Denormalising stays the fallback if the measurement (phase C4) shows the
probe is costly.

## Platform operations

An application role under these policies cannot create a pool, move an application to another pool, list every pool,
or run a job across pools (`LegacyDataReport`, `ReactivateExpired`, token and audit pruning): they need a connection
that bypasses (the table owner without `FORCE`, a superuser, or a `BYPASSRLS` role). The `auth_attempts` table has no
policy: its key is hashed and already carries the pool.

## Measured cost (phase C4)

`IDENTITY_RLS_MEASURE=1 go test -run 'TestMeasure$' -v ./migrations/rls/` (skipped otherwise). 40,000 users (20,000 per
pool), 120,000 refresh tokens, 80,000 access tokens; 3,000 sequential calls per cell on a local container, so the
absolute numbers are best-case and the comparison is what counts. One run per cell; the p95/p99 columns are noisy.

| Lookup | no policies | + `set_config` per call | policies on |
|---|---|---|---|
| users by email + pool | 41 µs | 44 µs | **5,821 µs** |
| users by id + pool | 40 µs | 41 µs | 43 µs |
| refresh token by hash | 51 µs | 55 µs | 70 µs |
| access token is active | 40 µs | 43 µs | 50 µs |
| sessions of a user | 42 µs | 43 µs | 57 µs |

(p50.) What it shows:

- Setting the parameter in the same batch costs about 3 µs at p50, nearly nothing: the single round trip holds.
- The child tables that ask their parent cost a primary-key probe: +10 to +20 µs at p50. The plan is an index scan on the
  child plus a `users_pkey` probe per candidate row; nothing scans. The parent-subquery policy is enough, and the
  denormalised `pool_id` is not needed for these.
- **The lookup by email was 140 times slower** (5,821 µs against 41 µs) on the first run, and the cost grew with the
  pool. `users.email` was `citext`, `citext_eq` is not `LEAKPROOF`, and Postgres will not use an index for a condition
  with a leaky operator once a policy applies, so it scanned the pool's users. Marking the function leakproof brought it
  back to 54 µs but needs a superuser. [Email column as text](2026-10-28-email-column-text.md) removed the cause
  instead: after migrations 032 and 033 the same cell measures 55 µs with the policies on (47 µs without them; a single
  run, noisier than the first). `rls.CitextLeakproof()` was written and then deleted, unreleased.

Not measured: concurrency, a database larger than memory, the write paths, and `SearchByEmail`
(an `ILIKE` prefix match) under the policies.

## Not done

- The lookups by secret before the pool is known (refresh, personal access and one-time tokens, passkey): with the
  policies on, the pool must be on the context first, which `identitygin` and consumers decide from the host or the
  application; nothing here resolves it.


## Tests

End to end under the restricted role, for all five Postgres stores (`user`, `auth`, `pat`, `tenancy`, `serviceaccount`;
`rls_test.go` in each, with `testhelper.RestrictedPool`): each store, built with `WithRowLevelSecurity()`, works in its
own pool; reads, lists and counts from another pool see nothing; updates, revocations and deletes from another pool
change nothing; an insert for another pool's user or application is refused; a store without the option is refused.
`tenancy` also shows what the application role cannot do: create a pool, create an application in another pool, or move
an application (platform operations). `auth` covers refresh tokens, sessions, backup codes (a transaction that carries the
pool) and the audit trail. As a control, with the policies not enabled all five tests fail.

`migrations/rls`: for the 18 tables, the rows visible to the default pool plus those visible to a second pool equal
the total, nothing is visible with the parameter unset, pool B sees exactly its own rows, and an insert for another pool
is refused. `user/postgres`: the store, connected as a restricted role, saves and reads in its pool, gets `ErrNotFound`
from another, and a raw query from another pool or with no pool sees nothing; a store without the option is refused.
