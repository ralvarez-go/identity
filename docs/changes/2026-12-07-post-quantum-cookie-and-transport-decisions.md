---
status: done
project: identity
date: 2026-12-07
related: [adr/0013-split-the-ml-dsa-access-token-over-two-cookies.md, guides/sessions-tokens-and-hybrid-encryption.md]
---

# Post-quantum cookie and transport decisions

## Why

The security and post-quantum work left decisions open, and the NSA warning of 2026-12-02 changed how
soon signatures should move. No code changed.

Decided:

- [ADR 0013](../adr/0013-split-the-ml-dsa-access-token-over-two-cookies.md): access tokens move to
  ML-DSA-65, split over two cookies, without waiting for 2030. ML-DSA-87 is not adopted.
- openbao ADR 0002 (plain HTTP on a one-host secrets network) and ralvapass ADR 0004 (transport and
  Valkey protection) are accepted.
- The new token restrictions stay: in ralvafi only the owner edits tags and a token cannot revoke
  itself; ralvagym refuses narrowed tokens on every surface.
- `AGENTS.md` lists `keys rotate` and `crypto reseal|preflight`.

Considered and set aside: server-side sessions (kept as a later option for control over sessions),
ML-DSA-44 in one cookie, claims sealed into the cookie, opaque tokens from identity. The reasons are in
the ADR and [the guide](../guides/sessions-tokens-and-hybrid-encryption.md).

## Impact and migration

Nothing deployed changes yet. Order:

1. Deploy the released security fixes.
2. Release `gin` with cookie splitting (`rhh8ys`) and upgrade every cookie application.
3. Make every verifier accept ML-DSA-65 (ralvafi `b98xa6`, ralvagym `m2t245`, ralvasend `dxjhge`,
   repuestos `rah737`).
4. Check that proxies accept the larger request, then switch the issuer (ralvapass `g6zhyn`).
5. Wait out token lifetimes and remove Ed25519 from the allow-lists and the JWKS. Forgery of Ed25519
   tokens stays possible until this step.

Separately, check what the live TLS endpoints negotiate.
