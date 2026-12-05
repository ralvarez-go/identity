---
title: Add algorithm-neutral signer and verifier types to auth/jwt
priority: p2
section: identity
topics:
    - security
    - post-quantum
---
## Why

`SigningKey`, `PublicKey`, `KeyedIssuer` and the JWKS types expose Ed25519.

## Work

Add generic types beside them (additive only), bind each key to one algorithm, accept only the configured allow-list, and publish and verify two algorithms at once.

## Done when

An issuer and verifier run with two registered algorithms in a test, and existing callers compile unchanged.

## Source

identity ADR 0012 (crypto agility and post-quantum adoption, proposed).
