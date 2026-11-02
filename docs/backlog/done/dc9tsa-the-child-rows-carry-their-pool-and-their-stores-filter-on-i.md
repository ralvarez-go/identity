---
title: 'The child rows carry their pool and their stores filter on it (`feat!`)'
priority: p2
section: identity
---

migrations 034-037 add `pool_id` to `personal_access_tokens`, `service_accounts` and `app_memberships`, backfill it and pin it with a composite foreign key; `pat`, `serviceaccount` and `tenancy` (Postgres and memory) filter every read and write by the pool on the context, with `WithRequiredPool()`; `tenancy` keeps its platform operations unscoped and gains `ErrUserNotFound`; `OtherPoolIsolation` runs in the `pat` and `tenancy` conformance suites; the policies on the three tables compare their own column.

change: [child rows carry their pool](../../changes/2026-10-29-child-rows-carry-their-pool.md)
