---
title: Make consumers select and report token algorithms
priority: p2
section: identity
topics:
    - security
    - post-quantum
    - redeploy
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

ralvapass reads `IDENTITY_ACCEPT_ALGORITHMS` into `VerifierConfig.Accept`,
mounts `jwt.PreflightHandler` at `/preflight` on its internal HTTP listener, and
signs OAuth access tokens through `auth/jwt.Signer.SignClaims`. Its issuer still
loads a single `IDENTITY_SIGNING_KEY_FILE` plus `IDENTITY_RETIRED_JWKS_FILE`
rather than `jwt.LoadKeyDir`; the other consumers remain.
