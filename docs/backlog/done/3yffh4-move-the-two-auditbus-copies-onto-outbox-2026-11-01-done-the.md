---
title: 'Move the two `auditbus` copies onto `outbox` (2026-11-01): done. The relay is the kit''s Relay over the existing `audit_outbox` table through a store and a sink adapter; no data migration. Merged into the buses'' default branches as port commits (finance `d4222c9f`, ralvagym `7877a8b`); the old `feat/bus-*` branches and worktrees are removed. The goose bump (3.28 to 3.29) was checked against the finance bus''s migration tests'
priority: p2
section: identity
topics:
    - identity
---
adr: [ADR 0003](../../adr/0003-shared-outbox-kit.md)
