---
title: 'Adopt the hardening in the services (their own backlogs are not updated): identity-service drops its service-account wrapper, token issuer and `callerauth` for the library and keeps its `identity.v1` servers; `contracts` gets the additive `identity.v1` changes and `oauth.yaml`; `identityclient` checks the token''s `client_id`; finance, ralvagym, repuestos and the notifier mount `HostMap`, delete their ad-hoc host-map code, and gain a two-pool end-to-end test; audit who sets `scope.WithPool` and `scope.WithApplication`'
priority: p1
section: identity
topics:
    - identity
---
plan: [multi-pool hardening](../../plans/2026-10-29-multi-pool-hardening.md)
design: [tenant resolution at the edge](../../designs/2026-10-29-tenant-resolution.md)
