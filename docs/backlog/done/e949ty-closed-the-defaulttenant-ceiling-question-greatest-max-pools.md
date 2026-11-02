---
title: 'Closed the `DefaultTenant` ceiling question (`GREATEST(max_pools, live pools)`, which would have been'
priority: p3
section: identity
topics:
    - identity
---

migration 053) as **not applicable** (owner, 2026-10-30): the audit cannot run on a deployment that predates 048, and 048 seeds `max_pools = 100` against 6/2/1/1 live pools, so a backfill would change nothing. Re-open only if a deployment ever holds more than 100 live pools

adr: [ADR 0009](../../adr/0009-tenants-above-pools.md)
change: [tenant quota audit](../../changes/2026-10-30-tenant-quota-audit.md)
