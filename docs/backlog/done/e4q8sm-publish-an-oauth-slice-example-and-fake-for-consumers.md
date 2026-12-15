---
title: Publish an oauth slice example and fake for consumers
priority: p2
section: identity
topics:
    - oauth
    - consumer
related:
    - identity#wm3ytk
    - identity#jfgw9e
---
## Why

ralvapass is the first consumer of `identity/v3/oauth` and carries the only worked wiring:
application lookup, user authenticator, token signer, HTTP routes and UI. Other deployments
would copy its adapters, and there is no in-memory fake for a consumer's conformance tests.

## Work

Add an `identitytest` fake or a documented example that mounts the oauth service over the
memory store with a fake application lookup, user authenticator and access-token signer. Show
the migration slice, CIMD resolver, refresh rotation and the authorize/token endpoints.

## Done when

A second consumer can mount the oauth slice from the example and run the same flow in tests
without importing ralvapass.

## Progress 2026-12-15

Implemented on `identity` working tree (unreleased):
- Added `auth/jwt.Signer.SignOAuthAccess` (`auth/jwt/signer.go`).
- Added `identitytest.NewOAuthServer` with `OAuthApps`, `OAuthUsers`, `OAuthAccessTokenSigner`, `Handler()`, and `Verifier()` (`identitytest/oauth_server.go`) plus `TestNewOAuthServer_EndToEndPKCEAndRefreshRotation`.
- Added `oauth.ExampleNewService` (`oauth/example_test.go`) demonstrating `oauth/migrations.FS`, `oauth/memory`, `oauth/cimd`, and authorize/consent wiring without importing `ralvapass`.
