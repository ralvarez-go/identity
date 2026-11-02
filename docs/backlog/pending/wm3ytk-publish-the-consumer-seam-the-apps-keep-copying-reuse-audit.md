---
title: '**Publish the consumer seam the apps keep copying** (reuse audit 2026-11-01). Three interfaces that belong here: `Port`, the narrow surface finance (`internal/identityport`, 142), repuestos (132) and ralvagym (`identityapi`, 225) each declare — their own docs say the method names are the library''s; a read-only `Mirror` (finance 681, ralvagym 794, Jaccard 0.76) that copies identity rows into an app database; and an HTTP/Connect fake in `identitytest/fakehttp` (ralvagym `internal/identityfake`, 319: an OAuth2 token endpoint, the JWKS and the Connect procedures, signing real EdDSA tokens). Each has two or three consumers, so the second-consumer rule is satisfied. Where `Port` lives is `identityclient`''s decision (its backlog has the counter-row); do not declare two. Origin: [reuse audit](../../reviews/2026-11-01-reuse-audit.md)'
priority: p2
section: identity
topics:
    - identity
---
