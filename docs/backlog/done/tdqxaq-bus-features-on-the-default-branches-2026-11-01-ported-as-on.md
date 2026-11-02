---
title: 'Bus features on the default branches (2026-11-01): ported as one commit each onto the new layouts, tested and merged. Ralvagym `main` `7877a8b` (the audit bus; its bootstrap tests need a live identity service, which was not available here). Finance `master` `1a27f058` and `d4222c9f` (the audit bus, the push-gone events reader and the metrics listener; the identity-mode switch, the Postgres throttle and `internal/noop` are not carried, because master retired them; invitation push kept on master''s version; the audit migration renumbered to `040`). Both are off by default and not deployed. Remaining: deploy and turn on the bus per environment'
priority: p2
section: identity
topics:
    - identity
---
