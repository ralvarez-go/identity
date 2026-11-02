---
title: 'Multi-pool hardening, phase 2, L0-14'
priority: p1
section: identity
topics:
    - identity
---

rename the host-map API to `HostApplication`/`HostMap`/`NewHostMap`, add `HostMap.Lookup`, the `ApplicationSource`/`ApplicationIdentity` port, `HostRef`, `NewHostMapFromSource` and the S1 `StaticApplicationSource`; `identitygin` never reads the database

plan: [multi-pool hardening](../../plans/2026-10-29-multi-pool-hardening.md)
design: [multi-pool hardening](../../designs/2026-10-29-multi-pool-hardening.md)
change: [L0-14 host map](../../changes/2026-10-29-host-map-and-application-source.md)
