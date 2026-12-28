---
title: Add RFC 7009 token revocation to oauth.Store and oauth.Service
priority: p2
section: identity
topics:
    - oauth
    - android
related:
    - a consumer backlog item
---
`go.ralva.dev/identity/v3@v3.9.0/oauth` has no token revocation endpoint or store method. Native
OAuth 2.1 clients (such as `app.ralva.fi`) need clean sign-out revocation in addition to local token
deletion.

Work:
1. Add `RevokeRefreshToken(ctx context.Context, tokenHash string, now time.Time) error` (idempotent
   for unknown/expired tokens per RFC 7009, revoking the token or its family) to `oauth.Store`,
   `oauth/memory`, and `oauth/postgres`.
2. Add `Revoke` on `oauth.Service` (public clients verify `client_id` with no secret; confidential
   clients authenticate as on `/oauth/token`; revoke only tokens belonging to the caller).
3. Add `PathRevoke = "/oauth/revoke"` and `RevocationEndpoint` on `oauth.Metadata`.
4. Extend the OAuth store conformance test and service tests to cover revoke, idempotent unknown
   token, cross-client refusal, and reuse after revoke.

## Progress (2026-12-18)

Implemented (uncommitted, not tagged/published):
- `oauth/model.go`: `PathRevoke = "/oauth/revoke"`, `Metadata.RevocationEndpoint`.
- `oauth/store.go`: `RevokeRefreshToken(ctx, clientID, tokenHash, now) error` (revokes family when
  owned by caller; no-op for missing, already-revoked, or foreign tokens).
- `oauth/service.go`: `Revoke(ctx, clientID, clientSecret, rawToken) error`, `Metadata` sets
  `RevocationEndpoint`.
- `oauth/memory/store.go` and `oauth/postgres/store.go` (reuses existing `GetOAuthRefreshToken` +
  `RevokeOAuthRefreshFamily` queries; no migration or sqlc regen needed).
- `oauth/oauth_revoke_test.go` covers public PKCE client, `RevocationEndpoint`, cross-client no-op,
  unknown/empty tokens, public client sending secret (`invalid_client`), and post-revoke refresh
  failure.
- Verified: `go test -short ./...` green; `golangci-lint run ./oauth/...` clean.
- Remaining: Postgres integration test against live DB container, commit/tag/publish new
  `identity/v3` release.
