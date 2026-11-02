---
title: 'Row-level security, what is left'
priority: p3
section: identity
topics:
    - identity
---

measure a database larger than memory and the writes to the RBAC tables, and run `PruneTokens`/`PruneAudit` under the platform role. Every policy is one equality since migrations 038-039 (no subquery is left), the platform role is documented and its pool administration and the bypass are tested, and the prefix search, a single-row write and 16 concurrent clients are measured; on this host the clock does not separate the equality from the old parent probe, only the plan does

change: [row-level security](../../changes/2026-10-28-row-level-security.md), [email column as text](../../changes/2026-10-28-email-column-text.md), [platform role and cost](../../changes/2026-10-29-rls-platform-role-and-cost.md), [every tenant row carries its pool](../../changes/2026-10-29-every-tenant-row-carries-its-pool.md)
guide: [operating with row-level security](../../guides/row-level-security.md)
