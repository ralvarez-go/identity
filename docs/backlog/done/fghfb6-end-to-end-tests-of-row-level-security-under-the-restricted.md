---
title: 'End-to-end tests of row-level security under the restricted role for the `auth`, `pat`, `tenancy` and'
priority: p2
section: identity
---

`serviceaccount` stores (the `user` store already had one), with a shared `testhelper.RestrictedPool`; a control run without the policies fails all five.

change: [row-level security](../../changes/2026-10-28-row-level-security.md)
