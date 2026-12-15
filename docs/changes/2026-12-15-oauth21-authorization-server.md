---
status: done
project: identity
date: 2026-12-15
related:
  - adr/0014-oauth-authorization-server-slice.md
  - backlog/done/jfgw9e-oauth-2-1-authorization-server-for-mcp-clients.md
---

# MCP-facing OAuth 2.1 authorization server in the oauth slice

## Why

ralvapass had the MCP OAuth 2.1 authorization server embedded in
`identity/oauth21`. The protocol is generic and belongs in the framework; only
its HTTP UI and deployment adapters belong to ralvapass. Moving it also closes
a token-signing gap: the old signer re-parsed PEM and called golang-jwt
directly, bypassing ADR 0012 algorithm selection.

## Impact and migration

- New packages: `go.ralva.dev/identity/v3/oauth` (models, protocols, ports),
  `oauth/cimd` (CIMD resolver), `oauth/memory`, `oauth/postgres`, and
  `oauth/migrations`.
- New `auth/jwt` method: `Signer.SignClaims(claims)` mints a JWS with the
  signer's algorithm and key id.
- `tokenhash` gained `SumBase64URL` and `Equal` for PKCE `S256` verification.
- Consumers adopting the slice apply `migrate.Slice{Name: "oauth", FS: oauthmigrations.FS}`
  after the core schema. Existing tables created by ralvapass's service
  migration are reused because the slice migration is `IF NOT EXISTS`.
- ralvapass implements `oauth.AccessTokenSigner` and
  `oauth.UserAuthenticator` in `identity/oauth`; HTTP routes and the HTML
  login/2FA/consent UI remain in `identity/rest`.
