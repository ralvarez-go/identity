---
title: 'The remaining database guards (done 2026-10-30, migration 051)'
priority: p2
section: identity
topics:
    - identity
---

`applications.is_root` only for the platform and only in a pool of the root tenant (`ErrRootApplicationPool`), `audit_events` append-only **by trigger** (`UPDATE`/`DELETE`/`TRUNCATE` refused to every other role), and a suspension reason that is not blank. The three candidates left open were closed by migration 052. See [the privilege model](../../guides/privilege-model.md)

change: [platform and audit guards](../../changes/2026-10-30-platform-and-audit-guards.md)
