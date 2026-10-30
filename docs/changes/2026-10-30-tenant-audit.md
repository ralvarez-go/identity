---
status: done
project: identity
date: 2026-10-30
related: [adr/0009-tenants-above-pools.md, changes/2026-10-30-tenant-lifecycle.md]
---

# A platform action on a tenant leaves a trail in both pools

Step (e) of [ADR 0009](../adr/0009-tenants-above-pools.md), decision 10. Audit was per pool, so an operator creating or deleting a tenant left its trail only where the operator lives; the tenant saw nothing. Each platform action is now recorded in the root tenant's pool **and** in the target tenant's admin pool.

## What changed

- **`Service.auditTenant`** (unexported) writes one event per pool through the existing `org.Auditor.AuditPool` port — no new port, no change to a consumer's adapter. The pools are the root tenant's `AdminPoolID` and the target tenant's `AdminPoolID`, without repeating one, so an action on the root tenant itself is written once.
- **The actions**: `tenant.create`, `tenant.delete`, `tenant.suspend`, `tenant.resume` and `tenant.quota`, with the tenant id in the detail and, where it applies, the code, the reason and the two ceilings. Each `AuditPool` call gets its own copy of the detail, so a consumer cannot mutate what the other call sees.
- **Suspend and resume** also keep the per-pool `pool.suspend`/`pool.resume` events the pool lifecycle already emits, so both the tenant-level and the pool-level view are complete.
- **No auditor, no change.** The lifecycle works without one, and the audit stays best-effort: nothing it does can fail the call, exactly as the port documents.
- **Tests**: the two-pool write for create, delete and quota (with the detail), the dedup when the action is on the root tenant, the lifecycle without an auditor, and — over the in-memory store — the tenant event plus the per-pool events of a suspension.

## The root half before `EnsureRoot`

Migration 048 leaves `RootTenant.admin_pool_id` NULL when no pool holds a root application. Until `EnsureRoot` (step f, waiting for the owner's bootstrap decision) creates the root pool, a platform action is recorded only in the target tenant's admin pool; the helper skips an empty root pool instead of writing an event with no pool. Once `EnsureRoot` runs, the second write appears with no further change.

## Verified

| Claim | Command |
|---|---|
| Both pools, detail and dedup | `go test ./org/ -run TestTenantAudit` |
| The suspension keeps the pool events | `go test ./org/memory/ -run TestSuspendTenant` |
| Whole module | `task check`; `go test -p 1 ./...` |
