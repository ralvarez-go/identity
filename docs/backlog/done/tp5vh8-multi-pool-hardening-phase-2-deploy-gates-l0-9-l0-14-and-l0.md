---
title: 'Multi-pool hardening, **phase 2, deploy gates** (L0-9, L0-14 and L0-15, done 2026-10-29)'
priority: p1
section: identity
topics:
    - identity
---

`auth` filters every read and write by the pool in Go; `identitygin` exposes `HostApplication`/`HostMap` and the `ApplicationSource` port with no database read in the transport; `identity validate --multi-pool` (the application role through `--dsn`: tables enabled and forced, the expected `pool_isolation` policy and no other, the role neither owner nor `BYPASSRLS`, read from the catalog) and `--mapping` with `--platform-dsn` (id, code and pool against the `applications` rows) ship, with `tenancy.ApplicationRef`/`Application.Verify` and the platform lookup. `migrations/rls/enable.sql` runs `FORCE`, is repeatable and is composed by schema area (`rls.Area`). One design finding: the stock command cannot see the service wiring, which `identity.New` already enforces under `Config.MultiPool`

plan: [multi-pool hardening](../../plans/2026-10-29-multi-pool-hardening.md)
design: [multi-pool hardening](../../designs/2026-10-29-multi-pool-hardening.md), [row-level security guide](../../guides/row-level-security.md)
change: [L0-9 auth filters](../../changes/2026-10-29-auth-store-pool-filters.md), [L0-14 host map](../../changes/2026-10-29-host-map-and-application-source.md), [L0-15 deploy gates](../../changes/2026-10-29-deploy-gates.md)
