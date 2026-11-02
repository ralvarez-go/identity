---
title: 'CI for the repositories still without the workflow'
priority: p3
section: identity
topics:
    - global
---

`identityotel` once identity v3 is published (it pins v2.13.0 and uses the unreleased observer), and the `libraries/web` repos once their package manager is confirmed; `identitygin` and `identityclient` keep their `workflow_dispatch` + `act` design. The 25 existing workflows are SHA-pinned with a standard `.actrc` (2026-10-28), so a new one copies that shape
