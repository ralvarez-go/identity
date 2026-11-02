---
title: 'The ceilings of a tenant are the platform''s (ADR 0009, decision 13'
priority: p2
section: identity
topics:
    - identity
---

done 2026-10-30, migration 049): a guard on `tenants` refuses `max_pools`, `max_applications`, `code`, the deletion, the two pool columns and the id from a role that is neither a superuser nor `BYPASSRLS`; `SetTenantQuotas` and the tenant delete answer `ErrPlatformRoleRequired` when it refuses, and renaming the tenant stays allowed (`tenant:update`). Still open in the family: `is_root` and the stored counters (c-bis)

adr: [ADR 0009](../../adr/0009-tenants-above-pools.md)
change: [tenant ceiling guard](../../changes/2026-10-30-tenant-ceiling-guard.md)
