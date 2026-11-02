---
title: 'Stored tenant counters (`pool_count`/`application_count`, c-bis) **rejected** by the owner'
priority: p2
section: identity
topics:
    - identity
---

the tenant row lock already makes the count exact, and a stored counter is a second invariant that can drift

adr: [ADR 0009](../../adr/0009-tenants-above-pools.md)
change: [stored counters rejected](../../changes/2026-10-30-reject-stored-counters.md)
