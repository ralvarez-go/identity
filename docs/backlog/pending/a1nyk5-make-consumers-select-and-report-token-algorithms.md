---
title: Make consumers select and report token algorithms
priority: p2
section: identity
topics:
    - security
    - post-quantum
    - redeploy
related:
    - a consumer backlog item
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

- the app reads `IDENTITY_ACCEPT_ALGORITHMS` into `VerifierConfig.Accept`, mounts `jwt.PreflightHandler` at `/preflight`, signs OAuth access tokens through `auth/jwt.Signer.SignClaims`, and now also supports `IDENTITY_SIGNING_KEY_DIR` (`jwt.LoadKeyDir`, a consumer backlog item).
- the app (`v0.5.0-rc.7`) upgraded to `identity/v3 v3.8.1`, unwraps `serviceauth.WithRevocation` for `jwt.PreflightVerifier`, mounts `jwt.PreflightHandler` at `/preflight` (`NewHTTPHandler`), and published `localhost:5000/consumer-app:v0.5.0-rc.7`.
- the app (`v0.1.0-rc.3`) upgraded to `identity/v3 v3.8.1`, reads the identity accept-algorithms setting, and mounts `jwt.PreflightHandler` at `/preflight` (`internal/reportsmcp`).
- a consumer client module (`client/v0.30.0`, tagged & pushed) upgraded to `identity/v3 v3.9.0` and exposes `Client.PreflightVerifier()`, unblocking the consumer apps `/preflight` wiring.
- the app (`4adda76e` on `test/sweep-sleeps`): upgraded a consumer client module to `v0.30.0` (`identity/v3 v3.9.0`, `contracts/identity v1.1.0`), added `Unwrap()` on `internal/identitymirror.Service`, mounted `jwt.PreflightHandler` at `/preflight` (`internal/api/paths`, `internal/api/router`), and added `TestServiceMode_Preflight` (`ML-DSA-65` verified; `go test -short ./...`, `task lint:style`, `paths:check`, `deadcode`, and targeted `golangci-lint` pass).
- the app (`a5daf14` on `main`): upgraded a consumer client module to `v0.30.0` (`identity/v3 v3.9.0`, `contracts/identity v1.1.0`), added `Unwrap()` on `internal/identitymirror.Service`, mounted `jwt.PreflightHandler` at `/preflight` (in the app's REST layer), and added `TestServiceModePreflight` (`ML-DSA-65` verified; `go test -short ./...`, `task lint:style`, `paths:check`, `deadcode`, and targeted `golangci-lint` pass).
- Remaining: tag and release the consumer apps (with one consumer app's `test/sweep-sleeps` merged to `master` when ready), bump home lab pins (`consumer-app:v0.5.0-rc.14`, `consumer-app:v0.5.0-rc.7`, `consumer-app:v0.1.0-rc.3`, plus the new consumer app releases), recreate stacks, and run `identity crypto preflight`.
