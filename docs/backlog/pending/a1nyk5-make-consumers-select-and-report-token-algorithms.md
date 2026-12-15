---
title: Make consumers select and report token algorithms
priority: p2
section: identity
topics:
    - security
    - post-quantum
    - redeploy
related:
    - ralvapass#k7m2qd
---
## Why

The identity release with algorithm selection only lets a deployment switch algorithms once every verifier is configurable and can be asked (`identity crypto preflight`).

## Work

After the release: in each consumer, read the allow-list from configuration (`jwt.ParseAlgorithms` into `VerifierConfig.Accept`), mount `jwt.PreflightHandler` on an internal route, and have the issuer load its keys with `jwt.LoadKeyDir`. Defaults keep EdDSA only; nothing switches by deploying this.

## Done when

`identity crypto preflight` reports every consumer ready for a test key.

## Source

Crypto agility work, 2026-12-04.

## Progress 2026-12-15

- `ralvapass` reads `IDENTITY_ACCEPT_ALGORITHMS` into `VerifierConfig.Accept`, mounts `jwt.PreflightHandler` at `/preflight`, signs OAuth access tokens through `auth/jwt.Signer.SignClaims`, and now also supports `IDENTITY_SIGNING_KEY_DIR` (`jwt.LoadKeyDir`, `ralvapass#k7m2qd`).
- `ralvasend` (`v0.5.0-rc.7`) upgraded to `identity/v3 v3.8.1`, unwraps `serviceauth.WithRevocation` for `jwt.PreflightVerifier`, mounts `jwt.PreflightHandler` at `/preflight` (`NewHTTPHandler`), and published `localhost:5000/ralvasend:v0.5.0-rc.7`.
- `ralvadocket` (`v0.1.0-rc.3`) upgraded to `identity/v3 v3.8.1`, reads `REPORTS_MCP_IDENTITY_ACCEPT_ALGORITHMS`, and mounts `jwt.PreflightHandler` at `/preflight` (`internal/reportsmcp`).
- `ralvapass/client` (`client/v0.30.0`, tagged & pushed) upgraded to `identity/v3 v3.9.0` and exposes `Client.PreflightVerifier()`, unblocking `ralvafi` and `ralvagym` `/preflight` wiring.
- `ralvafi` (`4adda76e` on `test/sweep-sleeps`): upgraded `go.ralva.dev/ralvapass/client` to `v0.30.0` (`identity/v3 v3.9.0`, `contracts/identity v1.1.0`), added `Unwrap()` on `internal/identitymirror.Service`, mounted `jwt.PreflightHandler` at `/preflight` (`internal/api/paths`, `internal/api/router`), and added `TestServiceMode_Preflight` (`ML-DSA-65` verified; `go test -short ./...`, `task lint:style`, `paths:check`, `deadcode`, and targeted `golangci-lint` pass).
- `ralvagym` (`a5daf14` on `main`): upgraded `go.ralva.dev/ralvapass/client` to `v0.30.0` (`identity/v3 v3.9.0`, `contracts/identity v1.1.0`), added `Unwrap()` on `internal/identitymirror.Service`, mounted `jwt.PreflightHandler` at `/preflight` (`gym/rest`), and added `TestServiceModePreflight` (`ML-DSA-65` verified; `go test -short ./...`, `task lint:style`, `paths:check`, `deadcode`, and targeted `golangci-lint` pass).
- Remaining: tag and release `ralvafi` and `ralvagym` (with `ralvafi` `test/sweep-sleeps` merged to `master` when ready), bump `homelab` pins (`ralvapass:v0.5.0-rc.14`, `ralvasend:v0.5.0-rc.7`, `ralvadocket:v0.1.0-rc.3`, plus the new `ralvafi` and `ralvagym` releases), recreate stacks, and run `identity crypto preflight`.
