---
status: done
project: identity
date: 2026-10-29
related: [designs/2026-10-29-multi-pool-hardening.md, changes/2026-10-29-service-account-client-ids.md, plans/2026-10-29-multi-pool-hardening.md]
---

# L0-10: the service-account lifecycle in the library

## What changed

- **Migration 043** adds to `service_accounts`: `previous_secret_hash`/`previous_secret_until` (rotation overlap) and `legacy_client_id`/`legacy_until`
  (the pre-prefix id), each pair set together or not at all, and a unique index on `legacy_client_id`.
- **`serviceaccount`.**
  - `RotateSecretKeepPrevious(id, keep)`: the previous secret also authenticates until it expires. Zero or less cuts it at once, as does a plain `RotateSecret`
    (the answer to a leak, tested while an overlap is open). Both digests are always compared in constant time.
  - `AuthenticateDetailed` returns `UsedPreviousSecret` and `UsedLegacyClientID` so the audit can say which credential got in; `Authenticate` is unchanged.
  - `RevokeAllForApplication(appID)` and `Lookup(clientID)` (an account without a secret, to tie a verified token back to its row).
  - `PrefixAccounts(ttl, dryRun)` gives the pool's unprefixed live accounts the `<pool id>.<random>` id and keeps the old one until `legacy_until`; the old id
    stops working when it expires or when `WithLegacyClientIDs(false)` is set.
  - Optional ports `OverlapRotator`, `ApplicationRevoker` and `Prefixer`; Postgres and a new in-memory adapter (`serviceaccount/memory`) implement them and
    run a shared `serviceaccount/storetest` suite (lifecycle, overlap, revoke by application, prefix, other-pool isolation).
- **`identity.ServiceTokens`** (`NewServiceTokens`, `ServiceTokensConfig`):
  - `ServiceToken(ctx, clientID, secret)`: the pool comes from the client id prefix (a legacy id routes to the default pool), the secret is checked inside that pool,
    the account's application must be live, and the keyed issuer signs `sub = sa:<client id>`, `aud` = the application's code, `client_id` = its id
    (`KeyedIssuer.IssueServiceToken`). Every refusal is `serviceaccount.ErrInvalidCredentials`. Audited (`service_token.issue`, `service_token.denied`) and
    rate-limited by client id (`FlowServiceToken`).
  - `AuthenticateCaller(ctx, raw)`: reads the subject without trusting it (`Verifier.PeekSubject`), loads the account and its application from the rows, and only then
    verifies the signature, expiry, audience and `client_id` against them. A user token, a revoked or removed account, a removed application, or a token minted for
    a different application than the account's current one is `auth.ErrTokenInvalid`. It returns a `Caller` and a context scoped to its pool and application.
- **`identity service-accounts prefix --pool <id> [--dry-run] [--legacy-ttl 720h]`**, tested against a database.

## Decisions and deviations

- **Standalone type, not a `Service` method.** The design named `identity.Service.ServiceToken`; it is `identity.ServiceTokens` instead, with its own config, so `identity.New`
  and `Deps` are untouched. A thin delegation on `Service` can be added when a consumer wants a single value.
- **`Config.AllowLegacyClientIDs`** is not a `Config` field: the deployment sets `serviceaccount.WithLegacyClientIDs(false)` on the account service it passes in.
- **The `Resolver` port of the design table is gone.** Option D (the prefix routes) made it unnecessary: no lookup happens before the pool is known.
- **IP rate limit** is left to the transport (the exchange has no request); the library limits by client id.

## Not done in this repo's slice

`identitygin` (token endpoint, `RequireCaller`), `identityconnect`, `identitygrpc`, `identityclient` and `contracts` belong to other modules.

## Verified

| Claim | Command |
|---|---|
| Both adapters follow the same rules | `go test ./serviceaccount/memory/`, `go test -p 1 ./serviceaccount/postgres/` |
| Overlap, legacy expiry, revoke by application, prefix | `go test ./serviceaccount/` |
| The exchange and the caller verification | `go test . -run 'ServiceToken\|AuthenticateCaller'`, `go test ./auth/jwt/` |
| The command | `go test -p 1 ./internal/cli/ -run ServiceAccounts` |
| Whole module | `task check`; `go test -p 1 ./...` |
