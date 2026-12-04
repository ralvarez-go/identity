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
