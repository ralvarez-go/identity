---
title: Add an identity crypto status command
priority: p2
section: identity
topics:
    - security
    - post-quantum
---
## Why

Only plaintext TOTP secrets can be counted, so nobody can tell when an old scheme or key version is safe to remove.

## Work

`identity crypto status`: counts per scheme and key version for password hashes, sealed TOTP secrets, stored OAuth tokens and signing keys, per pool, in table and JSON output. Never print secret material. Report scheme labels from item `dzzktp` as they appear.

## Done when

The command shows how many values remain on each scheme and key version, covered by a test.

## Source

identity ADR 0012 (crypto agility and post-quantum adoption, proposed).
