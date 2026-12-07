---
title: Verify hybrid TLS and header limits on live endpoints
priority: p1
section: identity
topics:
    - security
    - post-quantum
---
## Why

Recorded traffic can be decrypted later, so hybrid key exchange matters first (`docs/guides/sessions-tokens-and-hybrid-encryption.md`). What the live endpoints negotiate has not been checked.

## Work

Check each public endpoint, each cross-host link and each proxy to origin for `X25519MLKEM768`. Also check that proxies accept a request carrying a 5 KB access cookie. Needs the owner's OK to touch live hosts.

## Done when

The result per endpoint is recorded and every gap has an item.

Progress 2026-12-07 (deploy): ralvapass and ralvasend are deployed; ralvafi is not. No public endpoint or proxy has been checked.
