---
status: done
project: identity
date: 2026-10-28
related: [changes/2026-10-27-impersonation.md, backlog/identity.md]
---

# The impersonation token can live less than an access token

## Why

An impersonation token had no refresh token, so it died with the access token's lifetime — and no
shorter. A support session that ends when the ticket does had to wait for the ordinary access TTL,
and a deployment that wants a tighter window had no way to say so. The
[impersonation change](../changes/2026-10-27-impersonation.md) left it as a follow-up.

## What changed

- `auth.Config.ImpersonationTTL` — zero, the default, keeps the issuer's access lifetime; a positive
  value is the lifetime of an impersonation token. `identity.WithImpersonationTTL(d)` sets it, and
  the negative case and the unsupported-issuer case are rejected by `Service.Validate` (run by
  `New`) with `auth.ErrUnsupported`.
- `auth.AccessTokenTTLIssuer`, an optional extension of `TokenIssuer`:
  `IssueAccessFor(ctx, subject, claims, ttl)`. `TokenIssuer` keeps its signature, so no adapter or
  consumer implementation breaks; `auth/jwt.Issuer` and `auth/jwt.KeyedIssuer` implement it, and a
  compile-time assertion keeps them honest.
- The `auth/jwt` issuers cap the TTL at their own access lifetime: a configured value above it can
  never make an impersonation outlive a normal access token. `IssueAccess` and
  `IssueServiceAccess` are unchanged; the shared signing path takes the lifetime as a parameter.
- `auth.Service.IssueImpersonation` uses `IssueAccessFor` when a TTL is configured and
  `IssueAccess` otherwise. If `Service.Validate` was skipped and the issuer lacks the capability,
  the call fails with `ErrUnsupported` instead of minting a longer token.
- Tests: a short TTL is honored end to end (with the real `auth/jwt` issuer, through
  `identitytest`), a TTL above the access lifetime is capped, an issuer without the capability and
  a negative TTL are rejected at startup, and the issuer receives the configured value.

## Impact and migration

Additive and off by default: with `ImpersonationTTL` at zero nothing changes. To adopt it, pass
`identity.WithImpersonationTTL(15*time.Minute)` (or set `Config.Auth.ImpersonationTTL`); the issuer
must be one of the `auth/jwt` adapters, which a deployment using `Impersonate` already has. The
returned `Impersonation.ExpiresAt` and `WithAfterImpersonate` keep telling the truth about the
actual expiry, so a UI can show the shortened session to the administrator.

## Not included

- A per-call TTL (`Impersonate` with options): the setting is a policy, not a per-ticket choice. It
  is additive later if a support flow needs to pick five minutes.
- A default below the access TTL: zero keeps the current behavior, so the change needs no note in
  the release's breaking list. A deployment that wants the hardening opts in.
- Policy on the target (opted out, a customer tier): still the remaining half of the backlog item,
  to be a ready-made option rather than a `Before` hook.
