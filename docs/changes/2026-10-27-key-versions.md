---
status: done
project: identity
date: 2026-10-27
related: [plans/2026-10-26-better-auth-adoption.md, backlog/identity.md, adr/0002-accounts-table-for-federated-sign-in.md]
---

# Key versions for the SecretBox and the ceremony signing key

## Why

The `SecretBox` and `CeremonySigningKey` each held one key, so rotating either
broke what the old key had written: every sealed TOTP secret became unreadable,
every ceremony in flight failed verification. ADR 0002 stores provider tokens
sealed with the same `SecretBox`, and the OAuth relying party adds state and
nonce signing, so both must be born versioned or the first rotation would lose
user data.

## What changed

SecretBox:

- The stored form is `enc:v<N>:<sealed>`, where N is the key version. A box
  without versions is version 1, so every `enc:v1:` secret written before this
  change reads and writes exactly as it did.
- New optional port `auth.KeyedSecretBox` (`CurrentVersion`, `OpenVersion`).
  `totp.NewKeyringSecretBox(current, keys)` implements it; `totp.NewSecretBox`
  is the one-key, version-1 case.
- `TOTPSealer.Seal` writes with the current version, `Open` decrypts with the
  version in the prefix, and `Reseal(stored)` returns the secret sealed with the
  current version and whether it changed, for the caller to persist.
- An unknown, retired or malformed version fails with the new
  `auth.ErrUnknownKeyVersion`. A box without versions refuses any version but 1.

Ceremony signing:

- `Config.CeremonySigningKeys` (version to key) and
  `Config.CeremonySigningKeyVersion` (the version to sign with). Begin signs
  with the current version; Finish verifies with the version the signature names.
- A versioned signature is a 4-byte version followed by the MAC, and the MAC
  covers the version. A bare 32-byte signature is the old form, verified with
  `Config.CeremonySigningKey`. The version rides in `Signature`, so
  `RegistrationCeremony` and `LoginCeremony` are unchanged and a consumer that
  copies fields keeps working.
- A version missing from the keyring, a short key, a current version without a
  key, and a truncated or altered signature all fail with `ErrCeremonyTampered`
  (verification) or `ErrUnknownKeyVersion` / `ErrKeyTooShort` (`Validate`,
  which also gates Begin and Finish).

## Impact and migration

Additive; nothing changes until a keyring is configured. Rotation procedure:

- SecretBox: add the new key to the keyring and make it current; new writes use
  it. Run `Reseal` over the stored secrets (or let users rewrite them); drop the
  old key only when none is left on the old version.
- Ceremony signing: add the keyring with the new version current and keep
  `CeremonySigningKey` set; ceremonies signed before the change verify until
  they expire (`CeremonyTTL`). Then drop `CeremonySigningKey`, and later any old
  keyring version.

Callers that compared a stored secret with the literal prefix `enc:v1:` still
match for version 1; use `auth.IsSealedTOTPSecret` rather than the literal.

## Not included

- `BackupCodePepper` rotation (C8c). Changing the pepper still invalidates every
  peppered code. It is in the backlog and waits for a consumer that needs it.
- Lazy re-sealing inside the login path: `Reseal` is a tool for the caller, so
  no extra write is added to verification.
- No schema change: secrets are text.
