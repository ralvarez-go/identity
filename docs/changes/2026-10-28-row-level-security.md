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
- **The lookup by email is 140 times slower** with the policies on, and the cost grows with the pool. `users.email`
  is `citext`, `citext_eq` is not `LEAKPROOF`, and Postgres will not use an index for a condition with a leaky
  operator once a policy applies, so it scans the pool's users. With `rls.CitextLeakproof()` applied the cell falls to
  54 µs. That needs a superuser and is a security judgement (see its comment); a managed database without superuser
  needs another route, such as a `text` key column with its own unique index.

Not measured: concurrency, a database larger than memory, the write paths, and the other `citext` comparisons the
queries make (`SearchByEmail` prefix match, which is a `LIKE` and was not examined).

## Not done

- The lookups by secret before the pool is known (refresh, personal access and one-time tokens, passkey): with the
  policies on, the pool must be on the context first, which `identitygin` and consumers decide from the host or the
  application; nothing here resolves it.
- The email lookup needs `rls.CitextLeakproof()` or a different key to stay fast under the policies; until one is
  chosen, do not enable the policies on a large pool without it.
- The `auth`, `pat`, `tenancy` and `serviceaccount` stores are covered by the table-level test and by the shared
  policies, but only the `user` store has an end-to-end test under the restricted role.

## Tests

`migrations/rls`: for the 18 tables, the rows visible to the default pool plus those visible to a second pool equal
the total, nothing is visible with the parameter unset, pool B sees exactly its own rows, and an insert for another pool
is refused. `user/postgres`: the store, connected as a restricted role, saves and reads in its pool, gets `ErrNotFound`
from another, and a raw query from another pool or with no pool sees nothing; a store without the option is refused.
