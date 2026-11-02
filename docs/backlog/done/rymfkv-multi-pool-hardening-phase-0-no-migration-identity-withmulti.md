---
title: 'Multi-pool hardening, phase 0 (no migration): `identity.WithMultiPool` and `New`''s strict-config check, `scope.RequireApplication`/`ErrNoApplication`, `WithRequiredPool` on the auth and user stores (the Postgres guard covers the RLS setting path), `client_id` on every application-scoped access token with `RequireApplication` on both issuers and the verifier, `Verifier.ValidateAccessForApplication`, the pool filter on `IsAccessTokenActive`, the membership gate at `IssueTokenPair` and `Refresh`, `tenancy.WithMultiPool` refusing a repoint, the code tombstone on delete, `webauthn.Router`, `identity.Classify` over a single error table, `ScopeObserver`/`ScopeRefusals`, and the `identitytest.NewMultiPool`/`RunAttackMatrix` harness green over memory and Postgres (RLS setting on and off)'
priority: p1
section: identity
topics:
    - identity
---
plan: [multi-pool hardening](../../plans/2026-10-29-multi-pool-hardening.md)
design: [multi-pool hardening](../../designs/2026-10-29-multi-pool-hardening.md)
change: [phase 0](../../changes/2026-10-29-multi-pool-phase-0.md)
guide: [operating with more than one pool](../../guides/multi-pool-operations.md)
