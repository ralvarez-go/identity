---
status: done
project: identity
date: 2026-10-28
related: [changes/2026-10-27-key-versions.md, changes/2026-10-28-password-hash-report.md, backlog/identity.md]
---

# The legacy data is counted before its readers are retired

## Why

Four readers still accept an older format: unversioned TOTP secrets (plain text, when no `SecretBox` is
configured), backup codes written with the unversioned pepper (`h2:`) or as a bare SHA-256, unversioned
WebAuthn ceremony signatures (in flight for minutes, so not a stored quantity) and bcrypt password
hashes. Removing a reader breaks the data it reads, so the retirement has to wait for the data to be
migrated; the decision was to measure instead of guessing a date.

## What changed

- `identity.Service.LegacyDataReport(ctx)` returns, for the pool:
  - `PasswordHashes`, the same count `PasswordHashReport` already returned (Argon2id, bcrypt, other);
  - `PlaintextTOTPSecrets`, the enabled TOTP secrets that are not in the `enc:v<N>:` sealing — every one
    in a deployment without a `SecretBox`, and the older rows in one that adopted it;
  - `LegacyBackupCodes`, the stored codes that are not in the keyring form (`h3:v<N>:`) — the `h2:` rows
    and the bare SHA-256 ones, which is every code in a deployment without a pepper.
- Optional capabilities behind it: `user.PlaintextTOTPSecretCounter` (`user/postgres`, `user/memory`,
  and `user.Service` for Accounts) and `auth.LegacyBackupCodeCounter` (`auth/postgres`, `auth/memory`,
  and `Service.CountLegacyBackupCodes`). The in-memory stores implement both; the in-memory auth store
  has no pools, so it counts every code it holds.
- `user/storetest` and `auth/storetest` cover the two counts, so a third adapter is held to them.

## How it is used

Run it per pool before configuring a `SecretBox` or a `BackupCodePeppers` keyring (the count is what
the reseal/rehash work has to clear), and before a future major drops the plaintext TOTP reader, the
`h2:`/SHA-256 backup-code reader or bcrypt verification. The readers stay until the count is zero; this
change adds the instrument, not the retirement.

## Not included

- A reseal job: `auth.TOTPSealer.Reseal` and the login rehash already exist; scheduling them is the
  deployment's.
- Counting ceremony signatures: they live minutes, so there is no stored backlog to measure.
