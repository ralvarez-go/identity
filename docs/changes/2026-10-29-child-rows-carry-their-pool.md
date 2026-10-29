---
status: done
project: identity
date: 2026-10-29
related: [changes/2026-10-28-user-store-pool-scoped-by-id.md, changes/2026-10-28-row-level-security.md, designs/2026-10-28-tenant-isolation-threat-model.md, plans/2026-10-28-tenant-isolation-rollout.md, guides/row-level-security.md]
---

# The child rows carry their pool, and the stores filter on it

## Why

The [user store](../changes/2026-10-28-user-store-pool-scoped-by-id.md) became pool-scoped by id, but `pat`,
`serviceaccount` and `tenancy` reach their pool through a parent and their queries carried no predicate. With
the policies off, a call scoped to one pool read and changed another pool's tokens, accounts and memberships;
with them on, the same store returned nothing only because a DDL someone applied said so. The conformance
suites ran without the policies, so they proved the opposite of what a deployment gets.

## What changed

- **Migrations 034–037.** `034` adds `UNIQUE (id, pool_id)` to `users` and `applications`; `035`, `036` and
  `037` add `pool_id` to `personal_access_tokens`, `service_accounts` and `app_memberships`, backfill it from
  the parent and pin it with a composite foreign key (`(user_id, pool_id)`, `(app_id, pool_id)`). A row can
  never name a pool its user or application is not in, and a membership is pinned to both.
- **The stores filter by the pool on the context** (`scope.Pool`, or `scope.ErrNoPool` with the new
  `WithRequiredPool()`): `pat/postgres` and `pat/memory`, `serviceaccount/postgres` and `tenancy/postgres` and
  `tenancy/memory`. Every read, list, count and write compares the row's own `pool_id`; a row of another pool is
  "not found" and a write against it changes nothing, with the policies on or off.
- **`tenancy` keeps its platform operations unscoped**: the pool table (`GetPool`, `ListPools`, `CreatePool`,
  `DeletePool`, `RenamePool`), `CreateApplication`, `RepointApplication`, and `GetApplicationByCode`, which is
  how a caller learns which pool an application serves before it has one. Everything that acts on an
  application or a membership takes the pool. `Service.CanEnter` scopes the context itself from the pool it is
  given, and `RepointApplication` now drops the memberships before it moves the application, because they
  carry the pool and the composite key would refuse the move.
- **`tenancy.ErrUserNotFound`**: a membership cannot name a user of another pool; `Grant` reports that instead
  of the misleading `ErrApplicationNotFound` it gave for any foreign key before.
- **The policies on the three tables compare their own `pool_id`** (`migrations/rls/enable.sql`) instead of
  asking the parent: one equality, no per-row probe. The thirteen tables that still have no pool column keep
  asking.

## Compatibility

`feat!`: a call whose context names one pool no longer reads or changes a row of another. Concretely:

- `pat`: `GetByHash`, `ListByUser`, `Revoke`, `RevokeAllForUser` and `TouchLastUsed` answer for the pool on the
  context. A Bearer request must have the pool on its context before it reaches the token lookup.
- `serviceaccount`: `GetByClientID`, `List`, `SetSecretHash`, `Revoke` and `TouchLastUsed` likewise.
- `tenancy`: `GetApplication`, `ListApplications`, `SetRequireMembership`, `UpdateApplication`,
  `DeleteApplication` and every membership method take the pool; a caller that handled applications across
  pools must set the pool per call (or keep using the platform methods).
- A direct `INSERT` into the three tables must set `pool_id`; a `tests` fixture that omitted it now fails the
  not-null constraint. The stores do it.

## Tests

`OtherPoolIsolation` in `pat/storetest` and `tenancy/storetest`, run by both adapters (Postgres without the
policies and the in-memory stores): reads, lists and counts from another pool are empty; revocations, status
changes and touches do nothing; a grant in the wrong pool is refused; the row is unchanged in its own pool.
`serviceaccount/postgres` has the equivalent as its own test (it has no second adapter) plus the not-null and
composite-key cases. `WithRequiredPool()` has a test on each store. The `tenancy` suite and its Postgres tests
now scope their application and membership calls, and the platform-role test reads an application in its pool.
The RLS suite seeds the new column and still passes with the simpler policies.

**Update, same day:** [every tenant row carries its pool](2026-10-29-every-tenant-row-carries-its-pool.md) gave
the remaining ten tenant tables the column, so no policy asks a parent any more.

## Not done

- `auth` keeps its isolation in the use case (`userInScope`, the pooled sessions and audit) with the policies as
  the backstop; its store ports do not carry the pool, and that is documented rather than changed.
- The measurement does not cover the three tables, so the parent-probe saving of the simpler policies is not
  quantified.
- The lookups by a secret before the pool is known are still open ([the design](../designs/2026-10-29-secret-lookups-and-the-pool.md));
  this change makes the requirement explicit at the store, which is where it will show first.
