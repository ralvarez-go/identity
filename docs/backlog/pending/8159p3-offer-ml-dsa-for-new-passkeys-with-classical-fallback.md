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
settings. The default list is unchanged.

Research and verification completed in this workspace:

- **Database schema**: `migrations/005_add_webauthn_credentials.sql` stores
  `public_key bytea NOT NULL` (unbounded `bytea`), which holds full COSE AKP
  keys without schema migration (ML-DSA-44 1,312 B, ML-DSA-65 1,952 B, ML-DSA-87
  2,592 B raw key payloads plus ~10 B COSE map header).
- **Authenticator/browser landscape**: IANA/COSE registers ML-DSA as `-48`
  (ML-DSA-44), `-49` (ML-DSA-65), and `-50` (ML-DSA-87) via AKP (`kty=7`).
  Chrome 157+ DevTools virtual authenticator and 1Password 8.12.44+ support
  software ML-DSA passkey testing; Safari/Firefox and OS platform keychains rely
  on platform support; current FIDO2 hardware keys require new secure-element
  firmware; attestation MDS root certificates remain classical X.509.
- **Ceremony test**: Added `TestOfferMLDSA_RegistrationAndLoginMLDSA65AndClassicalFallback`
  in `auth/webauthn/adapter_test.go` using Go 1.27 `crypto/mldsa` (ML-DSA-65)
  and `crypto/ecdsa` (ES256 classical fallback) against the real `Adapter`
  `BeginRegistration`/`FinishRegistration`/`BeginLogin`/`FinishLogin` paths.

Still open: exercise registration and login interactively in a real browser
with a physical or virtual Chrome 157+ / 1Password authenticator against a live
deployment.
