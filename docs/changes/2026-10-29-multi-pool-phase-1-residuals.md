---
status: done
project: identity
date: 2026-10-29
related: [designs/2026-10-29-multi-pool-hardening.md, plans/2026-10-29-multi-pool-hardening.md, adr/0008-bind-credentials-to-the-application.md, changes/2026-10-29-multi-pool-phase-1.md]
---

# Multi-pool hardening, phase 1 residuals: the revoker, the ceremony rows and one-transaction approvals

## Why

The phase-1 core bound every credential to `(pool, application)`, but three pieces were
still open: `tenancy.CredentialRevoker` had no concrete implementation, the attack matrix
did not move a one-time token, a remembered device, a pending second factor or an OAuth or
WebAuthn ceremony between applications, and a widening approval recorded its vote and
applied the change in separate steps. This note closes those, with one forward-only migration
(041) for the Postgres `ott_kind` enum.

## What changed

- **The concrete `CredentialRevoker` (L0-8).** `auth/postgres` and `auth/memory` gained
  `RevokeSharedByPool` and `RevokeUserApplication` for access tokens, refresh tokens,
  one-time tokens and trusted devices; `pat/postgres` and `pat/memory` gained the same two
  methods for personal access tokens. The SQL filters by `pool_id` and `app_id` and applies
  the acceptance rule of ADR 0008; it is not RLS-only. `identity.NewCredentialRevoker`
  composes the stores that hold a deployment's credentials and implements
  `tenancy.CredentialRevoker`, scoping the context to the pool argument so
  `WithRequiredPool` and the RLS setting see the right tenant. `identitytest.NewMultiPool`
  and `NewMultiPoolPostgres` wire it, so the matrix now proves the revocation.
- **Migration 041 extends `ott_kind`.** The Postgres enum now includes `magic_link` and `email_code`, so the
  email sign-in flows can store their one-time tokens. The migration is `NO TRANSACTION` (`ALTER TYPE ...
  ADD VALUE`), and its down rebuilds the type only when no row uses the new values; otherwise it fails with
  an actionable message. The matrix now uses a real magic link for the OTT row.
- **The ceremony rows.** `identitytest.RunAttackMatrix` gained the rows the phase-1 core
  could not prove: a magic link issued in X is `auth.ErrTokenInvalid` in Y, a trusted
  device remembered in X is `auth.ErrTokenInvalid` at Y, a pending second factor begun in
  X is `auth.ErrTokenInvalid` at Y, an OAuth ceremony of X is `auth.ErrOAuthStateInvalid`
  at Y, and a passkey ceremony of X at Y is `auth.ErrApplicationMismatch` joined with
  `auth.ErrWebAuthnVerificationFailed`. The matrix also gained the revocation row: after
  narrowing `session_scope`, narrowing `pat_scope_max` or isolating an application, the
  shared refresh token and the pool-scoped PAT stop authenticating; suspending a
  membership cuts the user's session and the revoked token stays dead after a re-grant.
- **One-transaction approvals.** `tenancy.ApprovalApplier` is the optional atomic extension
  of `ApprovalStore`; `tenancy/postgres` implements it with the approval row locked
  (`SELECT ... FOR UPDATE`) inside `pgkit.Transactor`, and `tenancy/memory` under its single
  lock. The vote, the pool or application change and the decision commit together, and a
  failure leaves no vote or half-applied setting. `Service.ApproveSetting` uses it when the
  repository offers it and keeps the sequential path otherwise. A different `applied` result
  is reported by the store, so two concurrent approvers apply the change exactly once.
  `ApprovalVote.Decision` is the typed `tenancy.ApprovalDecision` (`VoteApprove`/`VoteReject`),
  not a bare string.
- **The revoker's effect on the matrix.** A suspension or a narrowing now revokes the
  credential, so `Refresh` answers `auth.ErrTokenRevoked` (or `auth.ErrTokenInvalid` when
  the store no longer accepts the row) instead of only refusing through the membership
  gate. The old row that expected a re-granted session to keep rotating was corrected:
  revoking is the point, and a new sign-in is the way back.

## Compatibility

- Additive: the new store methods are optional capabilities, `ApprovalApplier` is a new
  optional interface, and a repository without it keeps the sequential apply. The
  `CredentialRevoker` port and its calls were already in phase 1.
- A deployment that wants L0-8 wires `tenancy.WithCredentialRevoker(identity.NewCredentialRevoker(...))`
  with the auth store and the PAT store (and the trusted-device store when it is separate).
  Without it the policy still refuses a credential at the check, but a later widening can
  revive an unexpired one.
- The memory auth and PAT stores cannot read the pool's `session_scope` or an
  application's `isolated` flag, so their `RevokeUserApplication` revokes every shared
  credential of the user: a safe superset. Postgres applies the current policy exactly.
- Migration 041 is forward-only: run it with the rest. Its down rebuilds `ott_kind` only
  when no row uses `magic_link` or `email_code`, and otherwise fails with an actionable
  message.

## Verification

- `go test ./...` (memory and Postgres; the matrix runs with the RLS setting on and off).
- `task test:integration` runs both Postgres matrix variants.
- `go test ./migrate` applies and rolls back migration 041.
- `task check`: every step passes except `govulncheck`, which still reports only the Go
  1.27.1 standard-library advisories fixed in 1.27.2.
- `python3 -I .claude/skills/docs-architect/scripts/docs_lint.py docs`.

## Still open

- Phase 2 (`auth` store filters in Go, the RLS `FORCE` and role checks, the deploy gates)
  and phase 3 (service accounts, transports, `identityclient`).
