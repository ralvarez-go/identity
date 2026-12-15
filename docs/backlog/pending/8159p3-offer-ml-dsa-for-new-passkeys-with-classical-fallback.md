---
title: Offer ML-DSA for new passkeys with classical fallback
priority: p3
section: identity
topics:
    - security
    - post-quantum
---
## Why

`go-webauthn` v0.18.2 requests ML-DSA only through `CredentialParametersPQCRecommendedL3`. Authenticator and browser support has not been researched.

## Work

Research support, check public key column sizes, and add an opt-in on `auth/webauthn.Config`.

## Done when

Registration and login pass with an ML-DSA credential and with a classical one.

## Source

identity ADR 0012 (crypto agility and post-quantum adoption, proposed).

## Progress 2026-12-15

Opt-in added in `v3.8.1`: `webauthn.Config.OfferMLDSA` requests
`CredentialParametersPQCRecommendedL3()` (ML-DSA-44/65/87 ahead of EdDSA,
ES256, RS256); ralvapass exposes it as `offer_mldsa` in application WebAuthn
settings. The default list is unchanged. Still open: research authenticator and
browser support, check stored public-key sizes, and exercise a real ML-DSA
credential registration and login end to end.
