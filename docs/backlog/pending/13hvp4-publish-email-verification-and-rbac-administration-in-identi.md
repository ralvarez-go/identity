---
title: Publish email verification and RBAC administration in identity/v3/client
priority: p2
section: identity
related:
    - repuestos-edge-insiders#st6hmn
---
## Why
The consumer app repuestos-edge-insiders still keeps local `Verification` and `RBAC` interfaces in `internal/identitysvc`: `go.ralva.dev/identity/v3/client` lacks email verification (`VerifyEmail`, `ResendVerification`) and the RBAC administration methods (`EnsurePermissions`, `EnsureRole`, `CreateRole`, `ListRoles`, `GetRole`, `UpdateRole`, `DeleteRole`, `AssignRoleToUser`, `RemoveRoleFromUser`, `ListUserRoles`, `ListPermissions`, `ListRolePermissions`, `SetRolePermission`, `RemoveRolePermission`). The remote `go.ralva.dev/ralvapass/client` already implements the contract RPCs; only the port in this repo is missing the capabilities.

## Work
Add the capabilities to `identity/v3/client` (a `Verification` interface and an RBAC administration interface, composed into `Service`) with the exact method set above, keeping the existing split-by-capability style. Check whether `identity/v3/mirror` and the test doubles need the same methods or can stay partial.

## Done when
`go.ralva.dev/ralvapass/client` satisfies the new interfaces, `go test ./client/...` passes, and `repuestos-edge-insiders#st6hmn` can alias its remaining local interfaces and delete them.
