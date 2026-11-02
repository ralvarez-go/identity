---
title: 'Make three more values configurable'
priority: p3
section: identity
topics:
    - identity
---

`auth.Config.BackupCodeCount`, `identity.Config.MaxUserPageSize` and `MaxUserSearchResults`, and `authvalkey.NewPermCacheWithVersionTTL`; zero or negative keeps today's setting, and the TOTP period and digits, token lengths and minimum secret size stay fixed

change: [configurable limits](../../changes/2026-10-28-configurable-limits.md)
