---
status: done
project: identity
date: 2026-10-30
related: [adr/0009-tenants-above-pools.md, changes/2026-10-30-tenant-matrix.md, changes/2026-10-30-tenant-ceiling-guard.md]
---

# The tenant matrix rows run under the real policies

## Why

The matrix rows for the tenant layer ran over Postgres only with the stores' row-level-security *setting* on; the test
database does not enable the policies, so they proved the Go-side filters. The policies themselves were covered at the
adapter level (`org/postgres`), not by the matrix. The owner approved the variant on 2026-10-30.

## What changed

- **`identitytest.NewMultiPoolPostgresPolicies(tb, appPool, platformPool)`** builds the harness with the fixture and the
  platform's work (creating a tenant, setting its ceiling, deleting the root tenant) on a `BYPASSRLS` role, and `mp.Org`
  on a role the policies apply to, with the setting on. `testhelper.RestrictedPool` and `PlatformPool` provide both.
- **`identitytest.RunTenantMatrix`** runs the four tenant rows that make sense there: no reaching another tenant by id,
  the concurrent ceiling, no platform permission from a tenant, the root tenant protected. The cross-tenant row also reads
  through the store itself, so the **policy**, not the use case's Go-side filter, is what hides the other tenant's pool.
- The rows send platform work through a private `platformOrg()`, which is `Org` itself in every other harness, so
  `RunAttackMatrix` behaves as before.
- `TestIntegrationTenantMatrixRealPolicies` runs it, not in parallel (it turns the policies on for the package's database).

## What it showed

Running the rows under the policies exposed behaviour the Go-only harness hid, all of it consistent with decision 13:

- A call on the application role with **no tenant** on the context cannot see the tenant row, so even creating an
  application in a pool fails with `ErrTenantNotFound` (the quota trigger reads the pool's tenant). A tenant-scoped call
  must carry its tenant; the row now does.
- A call scoped to the **root** tenant on the application role cannot see, and so cannot re-ceiling, another tenant: the
  operator's cross-tenant work belongs to the platform connection. The row asserts the refusal.
- `DeleteTenant(root)` needs the platform connection to reach `ErrRootTenantProtected`; on the application role it ends
  earlier as `ErrTenantNotFound`.

## Impact and migration

Test support only: no migration and no change to a production package. `RunAttackMatrix` and the existing harnesses are
untouched.

## Verified

| Claim | Command |
|---|---|
| The four tenant rows pass with the real policies, and the store itself hides another tenant's pool | `go test ./identitytest/postgres/ -run RealPolicies -v` |
| The full matrix is unchanged over memory and Postgres | `go test -p 1 ./identitytest/...` |
