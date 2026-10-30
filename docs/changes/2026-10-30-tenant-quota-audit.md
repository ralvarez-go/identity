---
status: done
project: identity
date: 2026-10-30
related: [adr/0010-tenant-layer-implementation-decisions.md, adr/0009-tenants-above-pools.md, changes/2026-10-30-code-shape-audit.md, changes/2026-10-30-tenant-quotas.md]
---

# An audit of the tenants that already pass their quota ceiling

## Why

Migration 048 seeded the `DefaultTenant` with the default ceiling of 100 whatever it already held, and a ceiling may be
lowered after the rows exist (the triggers of migration 050 guard the insert, not the `UPDATE` of `tenants`). Before
deciding whether migration 053 must backfill that ceiling with `GREATEST(max_pools, live pools)`, the owner asked for a
measurement rather than a guess (2026-10-30).

## What changed

- **`migrate/audit/tenant_quota.sql`**, a read-only query for the platform role: one line per tenant whose live pools or
  live applications already pass the ceiling its own row declares, with the kind (`pools`/`applications`), the tenant, the
  live count and the ceiling. An empty result means no ceiling needs raising, the `DefaultTenant`'s included.
- The counting matches `CountTenantPools`, `CountTenantApplications` and the migration 050 triggers: live rows only, an
  application counted through the tenant of its pool. A deleted tenant and the root tenant are left out — the root tenant
  is exempt from the quota guards on purpose.
- A test runs it over a fully migrated database: a tenant over its pool ceiling, one exactly at it with a deleted pool, one
  over its application ceiling with a deleted application, a deleted tenant and the root tenant. Each excluded case is over
  its ceiling, so the test proves the exclusions rather than the absence of data.

## Not done

Migration 053: it waits for the audit to come back empty or to name the tenants to raise, which only the owner can run
against real deployments.

## Impact and migration

None: no code path calls the query, no migration changes, and no ceiling moves.

## Verified

| Claim | Command |
|---|---|
| The audit lists exactly the two over-ceiling tenants, and leaves out the one at the ceiling, the deleted tenant and the root tenant | `go test ./migrate/ -run TenantQuotaAudit` |
