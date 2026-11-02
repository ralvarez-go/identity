---
title: 'Migrate the consumers to `go.ralvarez.dev`.'
priority: p1
section: identity
topics:
    - identity
---

Done: `notifier-service` (`f3fb78d`), `finance-platform` (`3cf6ae8`), `repuestos-edge-insiders` (`4ac88a7`), `ralvagym` and `identity-service` (`feat/identity-v3` in each, merged and pushed), which also moved every remaining kit to `go.ralvarez.dev`. The freshness decision is settled: v3's fresh methods take the claims, and both keep the password-carrying surface behind an adapter until their RPC/contract carries `auth_time`.

Still open: `finance-platform-bus` and `ralvagym-bus`, whose audience-vs-source decision is the same one this item records.

Out of scope: `uns-platform` (thesis) stays on `identity` v1.12.5; it is not a consumer of this migration.

change: [module path v3](../../changes/2026-10-31-module-path-v3.md)
