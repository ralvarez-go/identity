---
title: 'Impersonation token lifetime: `auth.Config.ImpersonationTTL` and `identity.WithImpersonationTTL`, minted through the optional `auth.AccessTokenTTLIssuer` (`IssueAccessFor`) so `TokenIssuer` keeps its signature; zero keeps the access lifetime and a larger value is capped to it'
priority: p3
section: identity
topics:
    - identity
---
change: [impersonation TTL](../../changes/2026-10-28-impersonation-ttl.md)
