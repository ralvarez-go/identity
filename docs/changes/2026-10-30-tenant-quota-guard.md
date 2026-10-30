---
status: done
project: identity
date: 2026-10-30
related: [adr/0009-tenants-above-pools.md, guides/privilege-model.md, changes/2026-10-30-tenant-quotas.md, changes/2026-10-30-tenant-ceiling-guard.md]
---

# The quota holds for every writer: migration 050 guards the insert

## Why

ADR 0009, decision 9, puts the ceiling in the creating transaction, and the service did exactly that: `CreatePool` and
`CreateApplication` lock the tenant row and count before they insert. But the count lives in Go, so it bounds only the
calls that go through the service. The `user_pools` policy lets a connection with `app.tenant_id = T` insert a pool of
its own tenant, and nothing stopped a direct `INSERT` — from a bug, a job or a tenant-scoped connection — from passing
`max_pools` and `max_applications`. Migration 049 closed the same hole one row up (the ceiling could be raised);
050 closes it on the rows the ceiling counts.

## What changed

- **Migration 050** adds `user_pools_tenant_quota_guard` and `applications_tenant_quota_guard`, two `BEFORE INSERT`
  triggers that lock the tenant row, count the live rows and refuse the insert past the ceiling with SQLSTATE `IDQ01`.
  The root tenant is exempt, as it is in the service, and the count matches `CountTenantPools`/`CountTenantApplications`
  (live rows; an application counts through the tenant of its pool).
- **The triggers apply to every role**, because the ceiling is a rule of the tenant and not a privilege of the
  connection. A backfill that must exceed it raises the ceiling first.
- **The store maps `IDQ01` to `org.ErrTenantQuotaExceeded`**, the same sentinel the service's check returns, on
  `CreatePool` and `CreateApplication`.
- The service keeps its own check: it fails first with a clear error and it is what the in-memory adapter has. The
  trigger is the backstop for every other writer, so a Postgres creation counts twice (once in Go, once in the trigger);
  the count is an index scan and the symmetry with the memory adapter is worth it.

## Impact and migration

No data migration. `CreateTenant` is unaffected: a tenant is born with two pools and one console, which its ceiling
(`max_pools >= 2`, `max_applications >= 1`) already allows, and the incremental count lets them through. A deployment
that inserts pools or applications in bulk must raise the tenant's ceiling or split the work; a single insert past the
ceiling now fails with `ErrTenantQuotaExceeded` instead of succeeding.

Still open: `applications.is_root` has no guard, and the stored counters (c-bis) wait for the owner.

## Verified

| Claim | Command |
|---|---|
| A direct insert past the ceiling is refused for a superuser and for a tenant connection, and one with room passes | `go test ./org/postgres/ -run TestQuota_` |
| The migration creates both triggers and the rollback removes them | `go test ./migrate/ -run TestTenantQuotaMigration` |
| The service path still answers `ErrTenantQuotaExceeded` and the concurrency row still holds | `go test ./org/storetest/ ./org/postgres/ ./identitytest/...` |
| Nothing else moved | `go test -p 1 ./...`; `task check`; `docs_lint.py docs` |
