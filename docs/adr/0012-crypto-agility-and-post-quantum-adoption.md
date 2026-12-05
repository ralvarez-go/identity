---
adr: 12
status: accepted
date: 2026-12-03
project: identity
---

# Crypto agility and post-quantum adoption

## Context

Ed25519 access tokens and the passkey algorithms in use can be broken by a large quantum computer.
None exists, NIST IR 8547 is reported to deprecate RSA and elliptic curves after 2030, and AI-assisted
cryptanalysis has raised the uncertainty around both old and new schemes. The background and sources
are in [the guide](../guides/post-quantum-and-ai-cryptography-risk.md).

The module cannot change algorithms cheaply today:

- `auth/jwt` `SigningKey`, `PublicKey`, `KeyedIssuer` and the JWKS types are specific to Ed25519.
- `SecretBox` stores a key version (`enc:v<N>:`), not a defined scheme, and binds no context.
- `tokenhash.Sum` returns a bare hex digest with no scheme label.
- Password hashes are the exception: they identify themselves, and sign-in rehashes stale ones.

Consumers verify tokens in separate deployments, so verifiers and issuers cannot change at once. The
module only makes additive changes.

## Options considered

- **Switch to ML-DSA now** — early protection against forgery, but `golang-jwt` v5.3.1 has no ML-DSA
  method, every verifier must move first, and ML-DSA signatures take kilobytes.
- **Wait until a quantum computer or a break is announced** — no work now, but a rushed change to
  exported types and stored formats later.
- **Make algorithms replaceable now, adopt ML-DSA in stages** — some interface work now, and the
  switch becomes a rollout.
- **Configurable cipher suites** — flexible, but operators can choose weak combinations and the
  tested surface multiplies.

## Decision

Make algorithms replaceable now and adopt post-quantum schemes in stages.

1. **Schemes are a short list in code.** No operator-defined cipher suites.
2. **Signing sits behind generic signer and verifier types**, added beside the Ed25519 ones.
3. **Each key is bound to one algorithm.** The configured allow-list decides what is accepted, never
   the token header alone.
4. **Verifiers accept two algorithms during a migration.** The JWKS publishes both. Order: upgrade
   verifiers, switch the issuer, wait out token lifetimes, remove the old algorithm.
5. **Anything stored or signed that outlives a deploy names its scheme.** Unlabelled existing values
   are read as the first scheme.
6. **Targets:** ML-DSA for signatures (RFC 9964): ML-DSA-65 by default, ML-DSA-44 allowed for
   short-lived tokens where size matters. Hybrid X25519MLKEM768 for TLS. AES-256-GCM with additional
   data, HMAC-SHA256, SHA-256 and Argon2id stay.
7. **Only the Go standard library or audited libraries implement primitives.** FN-DSA and HQC are not
   adopted before their standards are final.

## Consequences

- A new algorithm becomes a new scheme and a rollout, with no change to callers.
- Two code paths must be maintained and tested during each migration.
- ML-DSA tokens need larger header and cookie budgets: about 3.2 KB of signature for ML-DSA-44 and
  4.4 KB for ML-DSA-65 in base64url. Opaque session tokens avoid this where it does not fit.
- Passkey algorithms depend on authenticators and browsers; classical fallback stays until their
  support is confirmed.
- Revisit when IR 8547 or the draft standards change, when a credible break of a scheme in use is
  published, or when authenticator support for ML-DSA is established.
