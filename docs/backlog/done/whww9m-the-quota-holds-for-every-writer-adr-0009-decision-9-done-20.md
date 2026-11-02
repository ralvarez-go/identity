---
title: 'The quota holds for every writer (ADR 0009, decision 9'
priority: p2
section: identity
topics:
    - identity
---

done 2026-10-30, migration 050): two `BEFORE INSERT` triggers on `user_pools` and `applications` lock the tenant, count and refuse past the ceiling with SQLSTATE `IDQ01`, mapped to `ErrTenantQuotaExceeded`; the root tenant is exempt. The service's check stays as the fast path

adr: [ADR 0009](../../adr/0009-tenants-above-pools.md)
change: [tenant quota guard](../../changes/2026-10-30-tenant-quota-guard.md)
