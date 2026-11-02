---
title: 'Prove and document the other half of row-level security, the platform role'
priority: p2
section: identity
---

`testhelper.PlatformPool` connects as a `BYPASSRLS` role, `TestBypassRoleSeesEveryPool` shows it reads every row of the 18 tables with no setting, and `TestRowLevelSecurity_PlatformRoleAdministersPools` lists every pool, creates one, moves another pool's application onto it and deletes both; the [operating guide](../../guides/row-level-security.md) states the two roles, what needs the platform one, the two quiet failures (a retention job under the application role deletes nothing; pool administration answers "not found") and the cost. `TestMeasure` gained the `ILIKE` prefix search (6 ms with or without the policies: no index serves it), a single-row write (41 → 88 µs) and a 16-client pass (throughput holds except on the write, which halves).

change: [platform role and cost](../../changes/2026-10-29-rls-platform-role-and-cost.md)
guide: [operating with row-level security](../../guides/row-level-security.md)
