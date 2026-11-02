---
title: 'Accept ADR 0006 and ship its mechanism'
priority: p2
section: identity
---

`pgkit` v0.10.0 (`WithTx`, `TxFromContext`, `DBTX`, `ContextDB`, `Transactor`) and v0.11.0 (`Setting`: transaction-local settings per call, in one batch), published; identity requires v0.11.0 and its five Postgres stores are built over `ContextDB` (`SaveBackupCodes` and `RepointApplication` join an outer transaction). No use case opens a transaction yet.

change: [stores over ContextDB](../../changes/2026-10-28-stores-over-context-db.md)
