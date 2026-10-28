---
status: done
project: identity
date: 2026-10-28
related: [changes/2026-10-27-key-versions.md, backlog/identity.md]
---

# The backup-code pepper can be rotated

## Why

`Config.BackupCodePepper` is one HMAC key. New backup codes were stored as `h2:` +
HMAC-SHA256(pepper, code), and validation recomputed that hash with the pepper in the
configuration. Replacing the pepper therefore made every stored `h2:` code unfindable: a user with
TOTP who keeps recovery codes would discover on their next lost device that the codes no longer
work. [Key versions](2026-10-27-key-versions.md) gave `SecretBox` and `CeremonySigningKey` a
versioned keyring; the pepper was the one secret left without one.

## What changed

- `auth.Config.BackupCodePeppers` (`map[int][]byte`) and `BackupCodePepperVersion`. Versions are
  positive, every key at least `MinSecretKeyBytes`, and the current version must name a key in the
  map; `Service.Validate` (run by `New`) enforces it with `ErrUnknownKeyVersion`/`ErrKeyTooShort`.
- New codes are written as `h3:v<N>:` + hex(HMAC-SHA256(key[N], normalized code)), a new prefix
  rather than a suffix on `h2:` so the two forms cannot collide. `BackupCodePepper` keeps its
  meaning: the key of unversioned `h2:` hashes, and the fallback when no keyring is configured.
  With neither, the legacy bare SHA-256 is still written.
- Validation computes one candidate per configured version, then the `h2:` one, then the legacy
  hashes of the normalized and the literal code — the same order as before, with the keyring
  inserted in front. An attempt costs N+3 lookups for N versions, which is fine for a handful of
  keys and a per-attempt-limited endpoint.
- Tests: a v1 code validates after the current version moves to v2, new hashes carry the new
  version, a retired version makes its codes invalid, the `h2:` and SHA-256 forms keep working, and
  the startup validation rejects a short key, version zero and a missing current version.

## Impact and migration

Additive: without `BackupCodePeppers` nothing changes. To rotate:

1. Add the current key as version 1 (`BackupCodePeppers{1: old}`), set
   `BackupCodePepperVersion=1`, and keep `BackupCodePepper` set while `h2:` codes exist: new codes
   become `h3:v1:`, old `h2:` ones keep validating.
2. To move to a new key, add version 2, set `BackupCodePepperVersion=2`, and keep version 1 (and
   the old `h2:` pepper) until its codes are used or regenerated.
3. Retire version 1 and `BackupCodePepper` once no `h2:`/v1 code remains.

A one-way hash cannot be re-sealed, unlike a TOTP secret: there is no lazy re-hash, because the
plain code only exists when the user presents it, and by then it is being consumed. Plan the
retirement against the codes' lifetime, not against a background job. The column is text and no
migration is needed.

## Not included

- Re-hashing a code on use: the code is consumed in the same operation, so re-storing it would be
  pointless.
- A maximum number of retained versions: each one adds a lookup, and the document above is the
  contract; a deployment with many versions is doing something else wrong.
- The same treatment for the password hasher: bcrypt over Argon2id is handled by `NeedsRehash`, not
  by a keyring.
