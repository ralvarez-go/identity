---
title: 'Pool-level suspension (first step of ADR 0009, done 2026-10-30, migration 045)'
priority: p2
section: identity
topics:
    - identity
---

`SuspendPool`/`ResumePool`, `CanEnter` refuses a suspended pool, `RevokeAllByPool` cuts every credential it holds, matrix row in memory and Postgres. The platform-only wall is in the database (migration 046, a trigger that also guards `allow_shared`). The pool lifecycle is audited through `identity.NewPoolAuditor`, and renaming or deleting a pool is also reserved to the platform role (migration 047)

adr: [ADR 0009](../../adr/0009-tenants-above-pools.md)
change: [pool suspension](../../changes/2026-10-30-pool-suspension.md)
