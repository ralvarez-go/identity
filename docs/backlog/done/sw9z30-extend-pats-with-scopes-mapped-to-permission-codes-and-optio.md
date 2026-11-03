---
title: 'Extend PATs with scopes mapped to permission codes (done 2026-11-02; the rate limit is separate)'
priority: p3
section: identity
topics:
    - identity
---

A personal access token can be narrowed to permission codes now: `pat.PersonalAccessToken.Permissions`,
`identity.CreatePATWithPermissions` (refuses a code the owner does not hold, `pat.ErrPermissionDenied`), `auth.Claims.Scopes` from
`AuthenticatePAT`, migration 054, and both stores with the `PermissionsRoundTrip` conformance case. Empty means no narrowing.

Left, in the follow-up item: the per-token rate limit, the `identitygin` enforcement (it pins the tagged module), and the
`contracts`/`identityclient` propagation.

plan: [adoption plan, E](../../plans/2026-10-26-better-auth-adoption.md)
change: [PAT permission scopes](../../changes/2026-11-02-pat-permission-scopes.md)
