---
title: 'Migrate the consumers to `go.ralvarez.dev`.'
priority: p1
section: identity
topics:
    - identity
---

Done: `notifier-service` (`f3fb78d`), `finance-platform` (`3cf6ae8`), `repuestos-edge-insiders` (`4ac88a7`). Blocked by one decision, the session freshness of the removed methods: `ralvagym`, `finance-platform-bus` (`feat/bus-consumers`) and `ralvagym-bus` (`feat/bus-audit`) call `DisableTOTP`, which is now `DisableTOTPFresh`. Their work is in a stash in each repository. `identity-service` stays on `identity/v2` v2.15.0 until the same decision is made

change: [module path v3](../../changes/2026-10-31-module-path-v3.md)
