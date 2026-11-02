---
title: 'Consumer follow-ups from the tenant-isolation and email changes (found by reading their code on 2026-10-28, not tested'
priority: p2
section: identity
topics:
    - identity
---

their backlogs are not updated): the identity-service `importer` matches `email = $2` as a natural key and must pass it lower case; finance `devseed` `ownerIDByEmail` must receive a lower-case address; any caller that acts on a user of another pool by id must put that pool on the context with `scope.WithPool` (the user store now answers `ErrNotFound`); an operator reading audit across pools must call `ListAudit` per pool; ralvagym and its bus `identitymirror` insert addresses as received and keep working through the lower-casing trigger

change: [email column as text](../../changes/2026-10-28-email-column-text.md), [user store scoped by id](../../changes/2026-10-28-user-store-pool-scoped-by-id.md)
