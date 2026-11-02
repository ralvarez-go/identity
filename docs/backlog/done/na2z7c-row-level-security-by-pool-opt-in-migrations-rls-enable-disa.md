---
title: 'Row-level security by pool, opt-in'
priority: p2
section: identity
---

`migrations/rls` (`Enable`, `Disable`), `scope.PoolSetting` and `WithRowLevelSecurity()` on the five stores; tested on 18 tables and end to end on the user store under a restricted role; measured (parameter ~3 µs, parent probe 10–20 µs).

change: [row-level security](../../changes/2026-10-28-row-level-security.md)
