---
title: Write the crypto rotation and migration runbook
priority: p3
section: identity
topics:
    - security
    - post-quantum
blocked_by:
    - zm4976
    - fcd2mj
    - 45s2j8
    - y28swe
---
## Why

No single guide covers rotating keys, moving schemes and rolling back.

## Work

A guide in `docs/guides/`: status, reseal, key rotation, preflight, rollback, and what cannot be bulk-migrated (password hashes wait for sign-in, token digests expire or are reissued, passkeys need re-registration).

## Done when

An operator can run a rotation from the guide alone.

## Source

identity ADR 0012 (crypto agility and post-quantum adoption, proposed).
