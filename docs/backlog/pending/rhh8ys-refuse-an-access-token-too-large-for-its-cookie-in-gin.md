---
title: Refuse an access token too large for its cookie in gin
priority: p2
section: identity
topics:
    - security
    - post-quantum
---
## Why

An ML-DSA-65 access token is about 4.9 KB (`docs/designs/2026-12-04-ml-dsa-token-prototype.md`); browsers drop a cookie over 4096 bytes without telling the server.

## Work

In `gin`, refuse at construction or at write time an access cookie that would pass the limit, and bump to the identity release with algorithm selection.

## Done when

A cookie transport given a token too large fails loudly, covered by a test.

## Source

ML-DSA prototype, 2026-12-04.
