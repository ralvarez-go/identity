---
title: 'OAuth 2.1 authorization server for MCP clients (CIMD + pre-registered clients)'
priority: p3
section: identity
topics:
    - identity
    - oauth
    - mcp
---

## Why

Remote MCP clients need a shared OAuth 2.1 authorization server; ralvapass grew
it in `identity/oauth21` and other deployments would otherwise copy it.

## Done (2026-12-15)

- Moved the generic protocol into `go.ralva.dev/identity/v3/oauth`: models,
  PKCE `S256`, CIMD resolver (`oauth/cimd`), discovery metadata, resource and
  client registry, authorization-code + rotating-refresh grants, consent, and
  family reuse revocation.
- Stores: `oauth/memory`, `oauth/postgres`; schema in `oauth/migrations` as a
  `migrate.Slice{Name: "oauth"}`.
- Token minting sits behind `oauth.AccessTokenSigner`; signing now goes
  through `auth/jwt.Signer.SignClaims` (algorithm allow-list aware).
- Decisions recorded in [ADR 0014](../../adr/0014-oauth-authorization-server-slice.md):
  pre-registered clients + CIMD, no DCR, PKCE S256, RFC 8707 resource binding,
  RFC 9207 `iss`, no `client_id` claim in MCP access tokens.
- ralvapass wired to the new slice; HTTP routes and login/2FA/consent UI stay
  there as deployment surfaces.
- Released as `v3.8.0` (slice and ML-DSA passkey opt-in); `v3.8.1` extracted
  the exported `Scope*`, `ErrorCode*`, `TokenTypeBearer` and endpoint-path
  constants used by consumers.

Not in scope: OIDC provider (ID token/userinfo), dynamic client registration,
token exchange or delegated `act` claims (separate item `45yqdq`/future).
