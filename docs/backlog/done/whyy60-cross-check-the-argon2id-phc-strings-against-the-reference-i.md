---
title: 'Cross-check the Argon2id PHC strings against the reference implementation'
priority: p3
section: identity
topics:
    - identity
---

`argon2-cffi` 25.1.0 (the same `phc-winner-argon2` C code the `argon2` CLI wraps, which is not installed) verified the adapter's output and parsed its parameters, and the adapter verified a hash argon2-cffi produced; that string is now a fixed test vector (`TestHasher_VerifiesAHashFromTheReferenceImplementation`), so the check runs offline

change: [Argon2id reference check](../../changes/2026-10-28-argon2id-reference-check.md)
