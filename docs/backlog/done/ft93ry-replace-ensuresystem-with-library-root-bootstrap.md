---
title: 'identity service: replace its `EnsureSystem` with the library''s root bootstrap (done 2026-11-02)'
priority: p2
section: identity
topics:
    - identity
---

([change](../../changes/2026-10-30-ensure-root.md)); the library side is done and its own backlog is not updated. Not library work

Done 2026-11-02 in identity service: `library.EnsureRoot` wraps `org.Service.EnsureRoot` (it creates the root tenant's pool and
application, or adopts the ones migration 048 moved there, and returns the console's application), `library.LookupRoot` reads them
without creating anything so the console is served exactly when a bootstrap ran, and `CreateOperator` scopes the operator to the
root tenant, its pool and its application. The local `EnsureSystem`, the `system` pool code, the `identity-admin` application code
and their pool scan are gone. The library's `identity.Service.EnsureRootAdmin` composes the same two calls (ensure the root, then
`EnsureAdmin` in its scope); identity service keeps them apart because its operator port is `EnsureAdmin`.

change: [the root bootstrap](../../changes/2026-10-30-ensure-root.md)
