---
title: Check that consumers accept a new algorithm before the issuer switches
priority: p3
section: identity
topics:
    - security
    - post-quantum
blocked_by:
    - tmn3yq
---
## Why

Verifiers run in separate deployments; switching the issuer early rejects every new token.

## Work

A preflight that sends a test token of the new algorithm to each listed consumer, or reads the algorithms each one reports, and fails if any is missing. The test token must grant no access.

## Done when

The preflight fails against a consumer that only accepts Ed25519.

## Source

identity ADR 0012 (crypto agility and post-quantum adoption, proposed).
