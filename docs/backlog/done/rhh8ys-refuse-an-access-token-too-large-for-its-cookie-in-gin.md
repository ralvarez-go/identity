---
title: Split a large access token over two cookies in gin
priority: p1
section: identity
topics:
    - security
    - post-quantum
---
## Why

An ML-DSA-65 access token is about 4.9 KB and browsers drop a cookie over 4096 bytes without telling the server
([ADR 0013](../../adr/0013-split-the-ml-dsa-access-token-over-two-cookies.md)).

## Work

In `gin`: write a token that does not fit as `<name>` and `<name>.1`, join them when reading, expire the second
cookie on a one-part write and on clear, and return an error for a token that does not fit two. Release it before
any issuer signs with ML-DSA-65.

## Done when

Tests cover one part, two parts, a stale or missing part, clearing and an oversized token.

## Source

ML-DSA prototype, 2026-12-04; ADR 0013.

Progress 2026-12-07: implemented in `gin` with tests (split, join, stale part, clear, too large). Left: commit, release
`gin` (needs the owner's OK), then the consumer items `ralvafi#43fmp8`, `ralvagym#4c60kt`, `ralvapass#scsva1`.
