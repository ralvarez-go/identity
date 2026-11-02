---
title: 'The three 051 candidates (done 2026-10-30, migration 052)'
priority: p2
section: identity
topics:
    - identity
---

a deleted pool, tenant or application cannot be restored to any role; `tenants.code` gets the `tenants_code_shape` `CHECK`; an application's `pool_id` moves only inside its tenant (`IDT01`, `org.ErrCrossTenantRepoint`), with a conformance row for both stores. The pool and application code shapes stay out, recorded as a follow-up

change: [tenant integrity guards](../../changes/2026-10-30-tenant-integrity-guards.md)
