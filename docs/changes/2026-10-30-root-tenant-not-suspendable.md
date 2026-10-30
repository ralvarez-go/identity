---
status: done
project: identity
date: 2026-10-30
related: [adr/0009-tenants-above-pools.md, changes/2026-10-30-tenant-lifecycle.md, changes/2026-10-30-tenant-suspension-atomic.md]
---

# The root tenant cannot be suspended

## Why

Suspending a tenant closes every one of its pools. The root tenant's pool is where the operators sign in, so suspending
it would lock out the people who could lift the suspension. The owner approved refusing it on 2026-10-30.

## What changed

- `Service.SuspendTenant` returns `ErrRootTenantProtected` for `RootTenantID`, after the platform check (a tenant-scoped
  caller still gets `ErrPlatformOnly`, as the attack matrix expects) and before anything is written or audited.
- The message of `ErrRootTenantProtected` now reads "cannot be deleted or suspended". Callers match it with `errors.Is`.
- `ResumeTenant` on the root tenant stays allowed, so a root pool closed another way (a direct `SuspendPool`) can be
  reopened.

## Impact and migration

No migration. A caller that suspended the root tenant now gets an error; none in the repository did.
`SuspendPool` on the root pool is still possible: the pool-level suspension is out of this change.

## Verified

| Claim | Command |
|---|---|
| The root tenant is refused with and without its pool seeded, and resume is allowed | `go test ./org/memory/ -run SuspendTenant_refusesTheRoot` |
| A tenant-scoped suspend of the root tenant is still `ErrPlatformOnly` | `go test ./identitytest/ -run AttackMatrix` |
