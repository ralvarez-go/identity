---
status: done
project: identity
date: 2026-10-30
related: [adr/0009-tenants-above-pools.md, changes/2026-10-30-tenant-scope-and-rls.md, changes/2026-10-30-tenants-schema.md]
---

# A pool carries its tenant, and the tenant is derived from it

Step 3 of [ADR 0009](../adr/0009-tenants-above-pools.md), second half. The pool row now says which tenant owns it, and the one way to put a tenant on a context is to read it from that row.

## What changed

- **`org.Pool.TenantID`**, read by `GetPool`, `GetPoolByCode` and `ListPools`, and written by `CreatePool`. A pool created without one joins `org.DefaultTenantID` (the column default), in the Postgres and in-memory stores alike; one created in the root tenant keeps it. It never changes afterwards (migration 048).
- **`Service.ScopePool(ctx, poolID)`** returns the context scoped to the pool **and** to the tenant read from its row. A context that already carries a tenant other than the pool's is refused with `org.ErrTenantMismatch`; one that agrees is left alone; an unknown pool is `ErrPoolNotFound`. The edge calls it once it has resolved the pool, before any other store call, so a request can never choose its tenant.
- **Conformance and matrix.** A `storetest` case (`PoolTenant`) run by both adapters, unit tests of `ScopePool`, and a matrix row, "the tenant comes from the pool row and a wrong one is refused", in memory and on Postgres with the RLS setting on and off.

## Not yet

An unknown tenant on `CreatePool` is left to the foreign key; mapping it to a typed error comes with the `Tenant` entity and its store, the next piece.

## Verified

| Claim | Command |
|---|---|
| The tenant is stored and read by both adapters | `go test ./org/memory/`, `go test -p 1 ./org/postgres/ -run Conformance` |
| Derivation and mismatch | `go test ./org/ -run ScopePool` |
| The matrix row, RLS on and off | `go test -p 1 ./identitytest/...` |
| Whole module | `task check`; `go test -p 1 ./...` |
