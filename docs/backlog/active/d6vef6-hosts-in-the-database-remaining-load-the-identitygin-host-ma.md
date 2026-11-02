---
title: 'Hosts in the database, remaining'
priority: p2
section: identity
topics:
    - identity
---

load the `identitygin` host map from `Service.ListHosts` at start-up (or a live resolver) so deployments drop the host file, and an RPC in identity-service for `identityclient` consumers. Library side done 2026-10-29 (migration 042, `application_hosts`)

change: [application hosts](../../changes/2026-10-29-application-hosts.md)
adr: [ADR 0007](../../adr/0007-resolve-the-tenant-at-the-edge.md)
