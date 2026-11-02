---
title: 'A tenant renames itself (done 2026-10-30)'
priority: p3
section: identity
topics:
    - identity
---

`org.TenantRenamer` and `Service.RenameTenant` with `requireTenantAccess` (platform, root tenant or the tenant itself; `ErrTenantMismatch` otherwise), `tenant:update` audited in the tenant's admin pool and, for a platform rename, in both. Additive, no migration

change: [tenant rename](../../changes/2026-10-30-tenant-rename.md)
