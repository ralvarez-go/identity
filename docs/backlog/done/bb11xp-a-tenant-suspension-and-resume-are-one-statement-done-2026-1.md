---
title: 'A tenant suspension and resume are one statement (done 2026-10-30)'
priority: p2
section: identity
topics:
    - identity
---

`org.TenantPoolSuspender` with `SuspendPoolsByTenant` on Postgres and memory, used by `Service.SuspendTenant`; the per-pool audit and revocation stay, and the fallback path is unchanged. `ResumeTenant` lifts them the same way (`org.TenantPoolResumer`)

change: [tenant suspension atomic](../../changes/2026-10-30-tenant-suspension-atomic.md)
