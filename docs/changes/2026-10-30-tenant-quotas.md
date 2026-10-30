---
status: done
project: identity
date: 2026-10-30
related: [adr/0009-tenants-above-pools.md, changes/2026-10-30-tenant-lifecycle.md]
---

# Tenant quotas are counted under the tenant row lock

Step (c) of [ADR 0009](../adr/0009-tenants-above-pools.md), done without a migration. `max_pools` and `max_applications` were written but never read; a tenant administrator could create past its ceiling. The create use cases now count inside their own transaction, holding a lock on the tenant row, so two concurrent creations cannot both pass it.

## What changed

- **`CreatePool`** resolves the tenant (the one named, or the default tenant), locks its row with `SELECT … FOR UPDATE`, counts its live pools and refuses with `ErrTenantQuotaExceeded` when the ceiling is reached. The lock and the insert are one transaction, in Postgres and in memory (the in-memory store holds its mutex). The two pools a tenant is born with already count.
- **`CreateApplication`** derives the tenant from the pool row (never from the context), locks that tenant and counts its live applications across all its pools. The console a tenant is born with already counts.
- **The root tenant is exempt**, as ADR 0009 decision 9 says. A platform creation in the root tenant passes whatever the row says.
- **`Service.SetTenantQuotas`** (platform-only, documented as such) validates the floor — two pools and one console — with `ErrInvalidQuota`, and the store writes the row. It is not delegable: a tenant does not own its ceiling, so the narrowing/widening rule of ADR 0008 does not apply.
- **Concurrency rows.** `TenantQuota` in the shared suite (the two born-with pools and the console fill the floor, raising it lets a creation through, the root tenant is exempt, an unknown tenant is `ErrTenantNotFound`) and two dedicated race tests — 20 goroutines against a ceiling of 5 admit exactly 3 — in memory and on Postgres with the row lock doing the work.

## Why no migration

The stored counters the backlog mentions (`pool_count`, `application_count` next to `max_pools`) are an **optimization**, not a requirement of ADR 0009: decision 9 asks for the check "in the creating transaction, holding a lock on the tenant row", which is what this change does. Counting is index-backed (`user_pools_tenant_id_idx`, the pool foreign key on `applications`) and runs once per creation. Adding stored counters later is additive but needs a numbered migration (049) and a backfill of both counters, with a guard so every pool or application write keeps them true; it is left for the owner to approve.

## Verified

| Claim | Command |
|---|---|
| The ceiling, both adapters | `go test ./org/memory/`, `go test -count=1 -p 1 ./org/postgres/ -run Conformance` |
| Concurrent creations | `go test -count=3 ./org/memory/ -run concurrent`, `go test -count=1 -p 1 ./org/postgres/ -run concurrent` |
| Whole module | `task check`; `go test -p 1 ./...` |
