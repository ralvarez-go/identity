---
title: Prototype an ML-DSA token issuer and verifier
priority: p2
section: identity
topics:
    - security
    - post-quantum
blocked_by:
    - tmn3yq
---
## Why

`golang-jwt` v5.3.1 has no ML-DSA method; RFC 9964 defines the JOSE encoding.

## Work

Choose a library with ML-DSA or write a thin signing method over `crypto/mldsa`, check it against RFC 9964 test vectors, and measure token size and cost for ML-DSA-44 and 65.

## Done when

Interoperable issue and verify, with sizes recorded and the parameter set chosen.

## Source

identity ADR 0012 (crypto agility and post-quantum adoption, proposed).
