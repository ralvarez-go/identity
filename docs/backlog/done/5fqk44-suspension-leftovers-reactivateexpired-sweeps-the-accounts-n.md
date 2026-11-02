---
title: 'Suspension leftovers: `ReactivateExpired` sweeps the accounts nobody signs in to (one `UPDATE` per pool,'
priority: p3
section: identity
topics:
    - identity
---

idempotent, count returned), `ListUsersFiltered` pages by `user.ListFilter{Status, ExpiredSuspensions}`, and `WithAfterSuspend` reports every suspension with `Replaced`; both stores implement the new optional capabilities and `storetest` covers them

change: [suspension leftovers](../../changes/2026-10-28-suspension-leftovers.md)
