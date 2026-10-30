---
status: done
project: identity
date: 2026-10-30
related: [adr/0009-tenants-above-pools.md, adr/0008-bind-credentials-to-the-application.md]
---

# The permission catalog: `system:*` for the root tenant, `resource:action` for the rest

Step (d) of [ADR 0009](../adr/0009-tenants-above-pools.md). The tenant layer named permissions (`system:tenant:create`, `pool:create`, …) but the library exported none of them, so a consumer had to spell the strings and classify them itself. The codes are now typed, validated and split into the catalog a tenant administrator holds and the one only the root tenant's administrators hold.

## What changed

- **`org.Permission`** (a `string` type with `String`, `System` and `Valid`) and the exported constants:
  - tenant: `PermissionPoolCreate`, `PermissionPoolDelete`, `PermissionApplicationCreate`, `PermissionTenantUpdate`;
  - system: `PermissionSystemTenantCreate`, `PermissionSystemTenantDelete`, `PermissionSystemTenantSuspend`, `PermissionSystemTenantList`, `PermissionSystemTenantQuota`.
- **`ParsePermission`** and `ErrInvalidPermission`: a code is either `resource:action` (two segments) or `system:resource:action` (three, the first exactly `system`). Each segment is `[a-z][a-z0-9-]*`; `system:tenant` and `pool:create:extra` are refused.
- **`IsSystemPermission` / `IsTenantPermission` / `Permission.System`**: the structural guardrail. A valid non-system code is a tenant permission, including a consumer's own `orders:read`; `system:*` is never one. The root tenant's administrators hold the system catalog, a tenant's hold the other.
- **`TenantPermissionCatalog` / `SystemPermissionCatalog`** return copies, so a caller cannot mutate the package's lists.

## What the library does not do

It does not resolve a user's permissions: `org` has no user store, and the consumer maps roles to codes (ADR 0008, and the design's "the consumer maps permissions to roles"). `identity.Service.EnsurePermissions`/`EnsureRole` already seed them. What this change adds is one place to name and classify the codes, so a consumer cannot grant `system:tenant:quota` to a tenant by misspelling it.

## Verified

| Claim | Command |
|---|---|
| Shape, classification and catalogs | `go test ./org/ -run TestPermission` |
| Whole module | `task check`; `go test -p 1 ./...` |
