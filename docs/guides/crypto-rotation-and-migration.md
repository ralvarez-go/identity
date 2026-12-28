---
status: active
project: identity
date: 2026-12-04
related: [adr/0012-crypto-agility-and-post-quantum-adoption.md, designs/2026-12-04-ml-dsa-token-prototype.md, guides/post-quantum-and-ai-cryptography-risk.md]
---

# Crypto rotation and migration runbook

How to rotate a key or change an algorithm without rejecting a live credential, and how to go back
([ADR 0012](../adr/0012-crypto-agility-and-post-quantum-adoption.md)).

## Before anything

- Every service that reads what you are about to change runs a release that understands it. Upgrade readers
  first, writers second.
- The database commands need a role row-level security does not filter (a superuser or `BYPASSRLS`). Keep the
  password out of the command line: set `IDENTITY_DSN` without one and use `PGPASSFILE`.
- Keys are read from files. Never paste a key into a flag, a `.env` or a ticket.

## What can be selected

| Thing | Choices | Selected by |
|---|---|---|
| Access-token signing | `EdDSA` (default), `ML-DSA-65`, `ML-DSA-44` | the key (`identity keys rotate`, or the file given to `jwt.ParseSignerPEM`) |
| What a verifier accepts | any of those; **EdDSA only when unset** | `VerifierConfig.Accept`, from `jwt.ParseAlgorithms` |
| Sealed TOTP secrets and OAuth tokens | AES-256-GCM bound to the owner | the key version of the `SecretBox` keyring |
| Backup-code and ceremony keys | HMAC-SHA256 | `Config.BackupCodePeppers`, `Config.CeremonySigningKeys` and their current version |
| Password hashes | Argon2id, bcrypt | the configured hasher |

The list is fixed in code. A new algorithm arrives with a release, never with configuration. ML-DSA-65 tokens
do not fit a cookie: read the [sizes](../designs/2026-12-04-ml-dsa-token-prototype.md) before choosing.

## See where you stand

```sh
identity crypto status --jwks https://id.example.test/.well-known/jwks.json
identity crypto status -o json > status.json
```

Counts per pool, scheme and key version. A key version or a scheme may be removed only when no row names it.
`unknown` means a value this release cannot classify: stop and find out what wrote it.

## Rotate the signing key or change its algorithm

Once per deployment, move the issuer to a key directory:

```sh
identity keys rotate --dir "$SECRETS_DIR/identity/jwt-keys" init --from current-ed25519.pem
```

The issuer loads it with `jwt.LoadKeyDir`. The directory is mode 700 and private keys 600: check the uid the
issuer runs as can read them. If the issuer sets `KeyedConfig.Accept`, list both algorithms until the last step.

1. **Upgrade verifiers.** Each one accepts both algorithms (`EdDSA,ML-DSA-65`) and serves
   `jwt.PreflightHandler`. A verifier with static keys also needs the new public key; one using `JWKSClient`
   reads it from the JWKS.
2. **Publish** the next key, then restart the issuer.
   `--token-ttl` is the longest access-token lifetime (impersonation and service tokens included) plus clock
   skew and the time a rolling restart takes. Round up: every later wait uses it.

   ```sh
   identity keys rotate --dir "$DIR" publish --alg ML-DSA-65 --token-ttl 30m
   ```

3. **Preflight.** List every consumer; one left out is not checked. Do not continue unless it passes.

   ```sh
   identity crypto preflight --dir "$DIR" \
     --consumer app-one=http://app-one.internal/preflight \
     --consumer app-two=http://app-two.internal/preflight
   ```

4. **Activate** (it waits 10 minutes after publishing, `--min-published`), then restart every issuer instance.

   ```sh
   identity keys rotate --dir "$DIR" activate
   ```

5. **Retire** the former key once its tokens have expired, then restart the issuer. The command refuses
   earlier. Count the wait from the last issuer restart.

   ```sh
   identity keys rotate --dir "$DIR" retire
   ```

6. **Remove the old algorithm** from every verifier's `Accept`.

`identity keys rotate --dir "$DIR" show` prints the stage and the keys. Key files are never deleted; once you
are sure there is no going back, destroy the retired private key yourself.

### Roll back

`identity keys rotate --dir "$DIR" rollback`, then restart the issuer.

| From | Goes back to | Note |
|---|---|---|
| published | one key, the next one unpublished | refused while a rolled-back activation's tokens are live |
| activated | the former key signs; the next one stays published | its tokens keep verifying |
| retired | the former key is published again | do it before removing the old algorithm from verifiers |

If verifiers already dropped the old algorithm, restore it in their `Accept` before the issuer rolls back.

### A compromised key

Do not wait: this rotation is for planned changes. Replace the key directory with a new key, remove the old
public key from every static key set, restart issuer and verifiers (a `JWKSClient` keeps a cached set until
its next refresh), and revoke sessions. Every token of the old key stops working, which is the point.

## Rotate the SecretBox key and reseal

1. Generate the new key with `identity keys generate secretbox` and store the base64 value alone (without the
   `SECRETBOX_BASE64=` name) in a file of the secrets store.
2. Give every service the keyring with both versions, **still sealing with the old one**.
3. Make the new version current everywhere (`totp.NewKeyringSecretBox`).
4. Dry run, then reseal. Both key versions are needed.

   ```sh
   identity crypto reseal --secretbox-key-file 1="$KEYS/secretbox-v1" \
     --secretbox-key-file 2="$KEYS/secretbox-v2" --dry-run
   identity crypto reseal --secretbox-key-file 1="$KEYS/secretbox-v1" \
     --secretbox-key-file 2="$KEYS/secretbox-v2"
   ```

5. Run `identity crypto status`. When no `totp-secret` or `oauth-tokens` row names version 1 or the `plain` or
   `gcm` scheme, remove the old key.

Every value is opened before any is written: a missing or wrong key changes nothing and the error names the
row. An interrupted run is resumed by running it again. `CHANGED MEANWHILE` above zero means a service wrote
during the run: run it again.

**Roll back:** the old key must still exist. Make it current in the services, then reseal with
`--secretbox-version 1`. Values stay bound to their owner, which releases before the bound scheme cannot read:
there is no rollback past that release. Moving a user to another pool needs the secret resealed.

The command uses the `SecretBox` of `auth/totp`. A deployment with its own implementation reseals with
`auth.TOTPSealer.ResealFor`.

## What cannot be bulk-migrated

| Data | Why | How it moves |
|---|---|---|
| Password hashes | the password is not stored | rehashed at the next sign-in; force a reset for the rest |
| Backup codes | only a hash is stored | keep the old pepper version until the user generates new codes |
| Refresh, one-time, access and trusted-device digests | the secret is not stored | they expire; or revoke them and users sign in again |
| Personal access tokens | the same, and they may not expire | the owner issues a new one; revoke the old |
| Service-account secrets | the same | `RotateSecretKeepPrevious`, then the client switches |
| Signed ceremonies | held by the caller | keep the old `CeremonySigningKeys` version for `CeremonyTTL` |
| Passkeys | the private key is in the authenticator | the user registers a new passkey |

## Adding an algorithm (maintainers)

- Signing: add a scheme to `schemes` in `auth/jwt/algorithm.go`. `TestAlgorithmConformance` holds it to the
  same guarantees. No caller changes; nothing accepts it until configured.
- Digests: a second scheme stores `"<scheme>:<digest>"` (`tokenhash.SchemeOf`); unlabelled rows stay
  SHA-256. Lookups by digest then have to try both.
- Sealed values: a new label after the key version, as `enc:v<N>:gcm-aad:`; teach `crypto status` and
  `crypto reseal` about it.
