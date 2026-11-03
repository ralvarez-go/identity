---
status: active
project: identity
date: 2026-11-02
related: [adr/0011-outbox-as-built.md]
---

# Personal access tokens with permission scopes and a budget

A PAT can now be narrowed to a set of permission codes and spend a per-minute budget of its own. The contract/`identitygin`
propagation is tracked separately.

## What changed

- **The model** (`pat`): `PersonalAccessToken.Permissions` and `InsertParams.Permissions`. Empty means "no narrowing", which is what
  every token issued before this change is. `Allows(code)` answers whether a scoped token covers a code, and
  `NormalizePermissions` trims, sorts, deduplicates and refuses a malformed code (`pat.ErrInvalidPermission`): segments of letters,
  digits, `-` and `_` separated by `:`, at most 64 codes of 64 characters.
- **The schema**: migration `054` adds `permissions text[] NOT NULL DEFAULT '{}'`. An unscoped token stores an empty array, so "no
  narrowing" and "not set" are the same row. The PAT queries carry the column; `sqlc` regenerated the Postgres adapter, and both
  stores (Postgres and memory) round-trip it. `pat/storetest` gained `PermissionsRoundTrip`, which both adapters run.
- **The use case**: `identity.CreatePATWithPermissions(ctx, userID, name, expiresAt, scope, permissions)`. It normalizes the codes,
  then refuses (`pat.ErrPermissionDenied`) any code the owner does not hold: a scope narrows, it never grants. `CreatePAT` and
  `CreatePATWithScope` delegate with no scopes.
- **The credential**: `auth.Claims.Scopes`, a `*auth.PermissionScopes` whose `Codes` are the token's. `AuthenticatePAT` sets it for a
  scoped token and leaves it nil for an unscoped one, so a middleware narrows without a second lookup.
- **The credential, not the check yet**: `identitygin.RequirePermissionWith` will refuse a credential whose scopes do not include the
  required code, in addition to the user still holding it. That change ships with the next identity release, because `identitygin`
  pins the tagged module; until then the scopes travel in the claims and a middleware written against this version can enforce them.

- **The budget**: migration `055` adds `rate_limit_per_minute` (zero means none). `CreatePATSpec` carries `RateLimit`,
  `pat.ValidateRateLimit` bounds it (0 to `pat.MaxRateLimit`, 60 000), and `AuthenticatePAT` spends one request through
  `Config.PATRateLimiter` when the row has a budget. `pat.ErrRateLimited` is the refusal; a limiter that errors lets the request
  through and logs, as the flow limiters do. `identity.NewMemoryPATLimiter()` is the single-process default;
  `identity.WithPATRateLimiter` takes a shared one (`ratelimit/valkey`).

## What is not here
- **`contracts` and `identityclient`.** `CreatePATRequest` and the claims message do not carry scopes yet, so a token created over
  the remote API is unscoped and a remotely verified PAT loses its scopes. Both follow in the same follow-up.
- **Anything that grants permissions.** A deployment still declares its catalog with `EnsurePermissions`; this only narrows what a
  token may exercise.

## Verification

`pat/storetest` (both adapters) proves the round trip and `Allows`; the root tests prove the narrowing, the refusal of a code the
owner does not hold, a malformed code, and that an unscoped token carries no scopes in its claims.
