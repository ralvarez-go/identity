---
status: active
project: identity
date: 2026-12-03
related: [guides/webauthn-passkeys.md]
---

# Post-quantum cryptography and AI risk to cryptography

## When to use

When choosing or changing an algorithm in this module or a consumer, or when judging news about
cryptography being broken. The news and standards status below are as of 2026-12-03 and move
quickly; re-check the sources before acting on them.

## Current and post-quantum cryptography

| | Current (classical) | Post-quantum (PQC) |
|---|---|---|
| Hard problems | Integer factoring, discrete logarithm | Lattices, hash functions, error-correcting codes |
| Key exchange | ECDH (X25519, P-256), finite-field DH, RSA | ML-KEM (FIPS 203) |
| Signatures | RSA, ECDSA, Ed25519 | ML-DSA (FIPS 204), SLH-DSA (FIPS 205) |
| Runs on | Ordinary computers | Ordinary computers |
| Quantum attack | Shor's algorithm breaks it | None known to be efficient |
| Maturity | Decades of scrutiny | Standardised in 2024 |

PQC is not quantum cryptography. Quantum key distribution needs special hardware and links; PQC is
software.

### What a quantum computer affects

- **Public-key cryptography** (RSA, DH, elliptic curves): broken by Shor's algorithm on a large
  enough, fault-tolerant quantum computer. No such machine exists today.
- **Symmetric ciphers and hashes** (AES, SHA-2, HMAC): Grover's algorithm gives at most a quadratic
  speedup. 256-bit keys and digests leave a wide margin.
- **Password hashing** (Argon2id, bcrypt): not a Shor target. Password strength stays the weak point.

### Sizes

| Scheme | Public key | Signature or ciphertext |
|---|---|---|
| Ed25519 | 32 B | 64 B signature |
| ML-DSA-44 | 1312 B | 2420 B signature |
| ML-DSA-65 | 1952 B | 3309 B signature |
| X25519 | 32 B | 32 B share |
| ML-KEM-768 | 1184 B | 1088 B ciphertext |

### Standards status

| Item | Status |
|---|---|
| FIPS 203, 204, 205 | Final (2024) |
| FIPS 206 (FN-DSA, Falcon) | No public draft found |
| HQC (planned FIPS 207), a non-lattice KEM | No published draft confirmed; final expected 2027 |
| NIST IR 8547 | Reported final on 2026-10-27: RSA and ECC deprecated after 2030, disallowed after 2035 |
| RFC 9964 | ML-DSA for JOSE and COSE, Proposed Standard, May 2026 |

The IR 8547 and draft statuses come from secondary sources. Confirm them on csrc.nist.gov.

### Harvest now, decrypt later

An attacker can record encrypted traffic today and decrypt it once a capable quantum computer
exists. This makes key exchange urgent for data that must stay secret for years. Signatures are
less urgent: forging one is only useful while the public key is still trusted.

## AI and cryptography

Two different risks are often mixed together: AI finding new mathematics that weakens algorithms,
and AI finding bugs in the software that implements them. The first is unproven in practice. The
second is already happening.

### Risk 1: AI-assisted cryptanalysis

| Claim | Confidence | Detail |
|---|---|---|
| Anthropic published theoretical lattice cryptography papers made with unreleased Claude models (2026-11-30) | Reported by several outlets | An algorithm that attacks some of the mathematics behind ML-KEM and ML-DSA asymptotically faster, on a quantum computer, for very large key sizes. Anthropic says it is still dramatically slower at real key sizes and that it could not turn it into a practical threat. |
| A 21-member Cryptography Incident Review Group formed (2026-11-29) | Reported by several outlets | It calls the attack's scale "galactic", expects it to be improved, and advises against delaying the PQC transition. |
| Google DeepMind agents found two weaknesses in 1024-bit RSA systems | One source, no detail | Treat as unverified. |
| AI has broken RSA-2048 or signature schemes | Rumour | No public evidence. |
| A classical weakness in 256-bit elliptic curves is coming | Speculation | One outlet's reading of an NSA checklist. |

Also reported:

- The Bank of England's November Financial Stability Report warned of frontier AI exploiting
  cryptographic vulnerabilities.
- VentureBeat reports that the NSA urged an immediate PQC transition for National Security Systems
  and endorsed hybrid X25519MLKEM768, that the UK NCSC urged urgent migration, and that Cloudflare
  moved its post-quantum target from 2029 to 2027.

What followed, and the choice of parameter set, are in
[Sessions, tokens and hybrid encryption](sessions-tokens-and-hybrid-encryption.md).

**Reading it:** nothing deployed is publicly known to be broken. The uncertainty has grown for both
families: lattices are newer and now under AI-assisted study, and classical public-key schemes
already have a known quantum break. The practical answer is to avoid depending on a single
assumption and to be able to change algorithms.

### Risk 2: AI finding implementation bugs

- AISLE reports that its system found all 12 vulnerabilities in the January 2026 OpenSSL release,
  some dating to 1998-2000. This is the vendor's own account.
- The June 2026 OpenSSL release included CVE-2026-45447, a use-after-free in PKCS#7 verification,
  credited to a Calif researcher working with Claude and Anthropic Research.

Attackers can use the same methods. The time between a bug existing and someone finding it should be
assumed to be shorter than before.

### Risk 3: AI against the people and flows around cryptography

This section is general security judgment, not part of the research above. Better phishing, voice
and video impersonation, and automated credential attacks do not break any algorithm, but they
target an identity system directly: passwords, one-time codes, account recovery and support
processes.

## What this module uses

| Use | Algorithm | Where | Quantum exposure | Action |
|---|---|---|---|---|
| Access tokens, shared secret | HS256, secret of 32 bytes or more | `auth/jwt/issuer.go` | Low | Keep; use a random secret |
| Access tokens, public key | EdDSA (Ed25519) | `auth/jwt/keys.go`, `keyed.go`, `jwks.go` | Broken by Shor | Plan an ML-DSA path |
| Passkeys | Library default list (classical: ES256 and others) | `auth/webauthn/adapter.go` | Broken by Shor | Plan to offer ML-DSA |
| TOTP secrets at rest | AES-GCM, 16, 24 or 32 byte key | `auth/totp/secretbox.go` | Low with 32 bytes | Deploy 32-byte keys |
| TOTP codes | HMAC-SHA1 | `auth/totp/totp.go` | Low; SHA-1 collisions do not apply to HMAC this way | Keep for authenticator compatibility |
| Passwords | Argon2id, bcrypt | `auth/argon2id`, `auth/password` | Not a Shor target | Prefer Argon2id |
| Bearer secret digests | SHA-256 | `tokenhash` | Low for high-entropy secrets | Keep |
| Signed ceremonies, backup codes | HMAC-SHA256 | `auth/ceremony.go`, `auth/backup_codes.go` | Low | Keep |
| Breached password lookup | SHA-1 | `auth/hibp` | Not a security primitive here; the service's protocol requires it | Keep |
| Federated sign-in | Whatever the provider signs with | `auth/oidc` | Depends on the provider | Follow providers' migrations |
| Transport (TLS) | Set by the deployment | consumers | Harvest now, decrypt later | Verify hybrid key exchange |

### Dependency readiness

- **Go 1.27** (this module is on 1.27.3) has `crypto/mldsa`, and supports ML-DSA in `crypto/x509`
  and TLS 1.3.
- **go-webauthn v0.18.2** verifies ML-DSA credentials when built with Go 1.27. Only
  `CredentialParametersPQCRecommendedL3` requests it; the default list does not. Which
  authenticators and browsers can create such credentials was not researched.
- **golang-jwt v5.3.1** contains no ML-DSA signing method. RFC 9964 defines `ML-DSA-44`, `-65` and
  `-87` and the `AKP` key type.

## Steps

### Now

1. Keep dependencies and the Go toolchain current, and run `govulncheck` in CI. This answers the
   risk that is real today.
2. Check that TLS between clients, services, Postgres and Valkey negotiates X25519MLKEM768. Go
   offers it by default; the other end and any proxy must support it, and a `CurvePreferences`
   setting can disable it.
3. Use 32-byte AES keys for `SecretBox` and long random HS256 secrets.
4. Turn on phishing-resistant sign-in: passkeys with `RequireUserVerification`, the breached
   password check, and rate limits. Review account recovery, which attackers target when the
   primary factor is strong.
5. Keep access tokens short-lived and practise key rotation (`KeyedConfig.Retired`,
   `NewKeyringSecretBox`).

### Next

6. Keep an inventory of algorithms (the table above) for each consumer, including certificates, SSH
   and commit signing, backups and CI credentials, which this module does not cover.
7. Make the algorithm replaceable. The `auth.TokenIssuer` port already allows a second issuer, but
   `SigningKey`, `PublicKey` and the JWKS types are specific to Ed25519.
8. Prototype an ML-DSA issuer and verifier behind that port. Measure token size first: an ML-DSA-65
   signature is about 4.4 KB in base64url, beyond the usual 4 KB cookie limit and close to some
   header limits. ML-DSA-44 is about 3.2 KB. Opaque session tokens avoid the problem.
9. Evaluate offering ML-DSA for new passkeys, with the classical algorithms still listed as
   fallback, and check stored public key column sizes.

### Watch

10. Follow the Cryptography Incident Review Group, NIST and the Go security announcements. Write an
    ADR when this module commits to a post-quantum signature scheme.
11. For long-lived, high-value signatures, consider SLH-DSA: it relies on hash functions, so a
    lattice advance would not affect it. Its signatures are much larger.

### Do not

- Write your own cryptography, or implement a PQC scheme outside the standard library or an audited
  library.
- Replace working classical cryptography with an unstandardised scheme because of a rumour.
- Postpone the PQC migration waiting for the AI question to settle.

## Troubleshooting

How to judge the next "encryption is broken" headline:

| Question | Why it matters |
|---|---|
| Is there a paper or a reproducible result? | Rumours spread before evidence |
| Which algorithm and what parameter size? | An asymptotic gain may be useless at real sizes |
| Classical or quantum computer? | A quantum attack still needs hardware that does not exist |
| Who has checked it? | Independent review separates results from announcements |
| Does this module use it? | See the table above |

## Sources

- [The Register: AI hasn't broken encryption](https://www.theregister.com/security/2026/12/01/phew-ai-hasnt-broken-encryption-and-thrown-the-world-into-chaos/5313561)
- [MIT Technology Review: AI's potential threat to encryption](https://www.technologyreview.com/2026/11/30/1150115/explain-ai-potential-threat-encryption/)
- [CoinDesk: cryptographers form a review group](https://www.coindesk.com/tech/2026/11/29/top-cryptographers-form-review-group-as-rumors-swirl-over-ai-breakthroughs-in-encryption)
- [VentureBeat: the cryptography crisis of 2026](https://venturebeat.com/security/the-great-cryptography-crisis-of-2026-whats-happening-and-what-should-you-do-about-it)
- [AISLE: 12 OpenSSL vulnerabilities](https://aisle.com/newsroom/press-releases/aisle-finds-12-vulnerabilities-in-openssl)
- [SecurityWeek: OpenSSL vulnerability found with AI](https://www.securityweek.com/openssl-patches-high-severity-vulnerability-found-with-ai/)
- [Cloud Security Alliance: NIST IR 8547 final](https://labs.cloudsecurityalliance.org/research/csa-research-note-nist-ir8547-pqc-transition-20261030-csa-st/)
- [PQAudit: HQC status](https://pqaudit.org/algorithms/hqc/)
- [RFC 9964: ML-DSA for JOSE and COSE](https://www.rfc-editor.org/info/rfc9964/)
- [Go 1.27 release notes](https://go.dev/doc/go1.27)
