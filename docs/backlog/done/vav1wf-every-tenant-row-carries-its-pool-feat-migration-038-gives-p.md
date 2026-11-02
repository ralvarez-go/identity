---
title: 'Every tenant row carries its pool (`feat!`): migration 038 gives `pool_id` to the six user-owned tables (`access_tokens`, `refresh_tokens`, `one_time_tokens`, `backup_codes`, `webauthn_credentials`, `trusted_devices`) and 039 to `roles`, `permissions`, `role_permissions` and `user_roles`, each pinned to its parent by a composite foreign key; every policy is one equality and no `EXISTS` is left in `migrations/rls`; the inserts derive the pool from the parent. Closes two writes the schema allowed: a role granted to a user of another pool, and a role paired with another application''s permission.'
priority: p2
section: identity
---
change: [every tenant row carries its pool](../../changes/2026-10-29-every-tenant-row-carries-its-pool.md)
