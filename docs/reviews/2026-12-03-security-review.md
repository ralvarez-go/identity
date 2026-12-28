# Security review: auth, authorization, signing and cryptography

Date: 2026-12-03, revised 2026-12-28. Scope: the identity library and its consumers. This review
originally covered the whole estate. The consumer-specific findings were moved into each consumer's
own repository as a dedicated security-findings review (see "Where the consumer findings went"), so
this library can be published without naming them. Only the identity library's own findings remain
here.

**Method:** read-only source review in four parallel passes, plus `govulncheck` and, for the
consumer apps, `gitleaks` on history. Nothing was exploited or probed live. "Verified" below means
the main reviewer re-read the code for that finding; the rest come from a single pass. PLAUSIBLE
marks anything depending on unread code or deployment state.

## Summary

| Area | Critical | High | Worst problem |
|---|---|---|---|
| identity library | 0 | 0 | Five Medium gaps |
| Consumer apps and other projects | 2 | 6 | Relocated — see each consumer's repo |

## Where the consumer findings went

The Critical, High and most Medium/Low findings in this review described consumer apps and other
projects, not the identity library. To publish this library without naming them, each set was moved
on 2026-12-28 into that consumer's repository as a dedicated security-findings review. The
identity library's own findings below are the only ones kept here.

## Patterns across projects

1. **Fail-open defaults:** an empty token or secret disables the check, and MCP servers open
   without a key.
2. **Control endpoints published on all interfaces** with weak or no auth.
3. **Token scopes are not enforced** by some consumers.
4. **Revocation and membership changes do not propagate.**
5. **Encryption without context binding:** `SecretBox` seals with nil AAD.

## identity library

No Critical or High. `govulncheck` clean in all three modules. Medium items 1 to 5 verified.

| # | Sev | Where | Issue | Fix |
|---|---|---|---|---|
| L1 | Medium | `pat.go:250-304` | `AuthenticatePAT` skips the application entry gate: a user never admitted to an invite-only app can pass with a pool-scoped token (needs that pool configuration) | Call `CanEnter` when an application is on the context |
| L2 | Medium | `account.go:172-194`, `recovery.go:85-91` | Email-change token is not bound to an address; password reset leaves the pending change and its token alive | Bind the address to the token; revoke on reset and change |
| L3 | Medium | `webauthn.go:14`, `totp.go:17-78`, `gin/passkeys.go:136-181` | Passkey and TOTP enrolment need no fresh authentication: a stolen session can persist | Claims-taking `Fresh` variants, used by gin routes |
| L4 | Medium | `auth/service_webauthn.go:275-303`, `auth/webauthn/adapter.go:178` | Email-first passkey login issues tokens without TOTP, and user verification is not required by default | Force verification, or require TOTP when it is absent |
| L5 | Medium | `servicetokens.go:133-215` | A suspended pool's service accounts still mint and authenticate | Check pool state in both paths |
| L6 | Low | `account.go:33-52` | `ChangePassword` is unthrottled | Attempt limiter |
| L7 | Low | `auth/jwt/jwksclient.go:97-138` | A cancelled caller aborts the JWKS refresh and blocks retry for 30 s | Detached context, singleflight |
| L8 | Low | `oauth.go:420`, `flowlimit.go:127` | OAuth callback limit is one bucket per provider and pool: easy lockout | Key by client IP |
| L9 | Low | `auth/ceremony.go:157-186` | Stateless signed ceremony omits pool and application | MAC them, or require a store |
| L10 | Low | `auth/totp/secretbox.go:74,95` | Nil AAD: a database writer can move sealed secrets between users | AAD of purpose, pool and user, versioned |

Checked and sound: JWT algorithm pinning, audience and expiry; atomic refresh rotation with reuse
detection; OAuth state, PKCE and nonce; TOTP replay guard when configured; single-use backup codes;
Argon2id bounds; constant-time comparisons; RLS forced on pool tables.

## Fix order (identity library)

Library Mediums first (L1 to L5), then the Lows. The consumers' own fix orders live in their
relocated reviews.

## Signing and cryptography

| Use | Current | Note |
|---|---|---|
| Access tokens | Ed25519; HS256 also supported | Sound today; not post-quantum |
| Passwords | bcrypt default; Argon2id available | Switch the default |
| Data at rest | AES-256-GCM for TOTP secrets | Add AAD |
| Transport | Often plaintext inside compose networks | Add TLS or isolate |

Post-quantum background:
`libraries/ralvarez-go/identity/docs/guides/post-quantum-and-ai-cryptography-risk.md`.

## Not covered

- identity: org delegation and approvals, migrations 046-053, CLI, memory adapters, `gin/audit.go`,
  `otel`.
- Consumer apps beyond the relocated findings; no `pip-audit` or `npm audit`. Secret history was
  not scanned for the identity consumer apps.
