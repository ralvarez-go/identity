---
title: 'Migrate the consumers to `go.ralvarez.dev`.'
priority: p1
section: identity
topics:
    - identity
---

Done: `notifier-service` (`f3fb78d`), `finance-platform` (`3cf6ae8`), `repuestos-edge-insiders` (`4ac88a7`), `ralvagym` and `identity-service` (`feat/identity-v3` in each, merged and pushed), which also moved every remaining kit to `go.ralvarez.dev`. The freshness decision is settled: v3's fresh methods take the claims, and both keep the password-carrying surface behind an adapter until their RPC/contract carries `auth_time`.

**Closed 2026-11-03:** the two `-bus` modules are gone. They were worktrees of the parent repos (`feat/bus-consumers` in
`finance-platform`, `feat/bus-audit` in `ralvagym`) and neither the worktrees nor the branches exist any more, locally or on
the remote; the bus work lives inside the apps (`internal/auditbus` in both, `internal/eventbus` in identity-service). Nothing
is left to migrate, and the "apply the same change to `finance-platform-bus`" notes in `9dewqz` and `ka1225` are stale for the
same reason.

Out of scope: `uns-platform` (thesis) stays on `identity` v1.12.5; it is not a consumer of this migration.

change: [module path v3](../../changes/2026-10-31-module-path-v3.md)
