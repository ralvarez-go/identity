---
status: done
project: identity
date: 2026-10-28
related: [changes/2026-10-27-impersonation.md, changes/2026-10-28-impersonation-ttl.md, backlog/identity.md]
---

# An impersonation target can be refused by policy

## Why

The built-in impersonation checks covered the mechanics — a fresh actor, a target that exists, is
active and is not an administrator — but not the policy: a customer who opted out of support
access, an account on a tier without it, a contractual restriction. The only seam was the generic
`WithBeforeImpersonate`, which receives just the ids and the reason, so a policy that needs the
target account had to fetch it again and reproduce the built-in error wrapping.

## What changed

- `identity.WithImpersonationPolicy(fn ImpersonationPolicy)`, with
  `ImpersonationTarget{Target user.User, ActorID, TargetID, Reason}`. The target is the one the
  built-in checks already loaded, so the policy costs no query.
- It runs inside the target check: after not-oneself, the reason bound, the active status and the
  administrator refusal, and before the `Before` hooks. A veto therefore mints no token and fires
  no `AfterImpersonate` audit event.
- Error contract: wrap `auth.ErrImpersonationDenied` for a refusal, which `identitygin.ErrorProblem`
  already maps to 403; any other error is an infrastructure failure and maps to the sanitized 500.
  This keeps a policy backend outage from looking like a policy decision.
- Tests: a vetoed target gets `ErrImpersonationDenied` and leaves no token or audit event; an
  allowed target goes through and audits; a policy error that is not a denial propagates as such.

## Impact and migration

Additive: without `WithImpersonationPolicy` nothing changes. The policy is the right place for an
opt-out or a tier check; the `Before` hook remains for anything that does not need the account
(a ticket id in the reason, an external approval) and for audit. `ImpersonationTarget.Target` is the
`user.User` the use case loaded, with its `Suspension`, roles already checked and status validated,
so a policy should not re-read the store.

## Not included

- A per-call policy or a list of opted-out ids: the option is a function, so the application owns
  the storage and the cache behind it.
- Denying by role beyond the administrator: the built-in rule protects `Config.AdminRole`; a
  deployment with more privileged roles expresses that in its policy.
- Passing the target to `WithBeforeImpersonate`: the generic hook keeps its narrow input, and the
  dedicated option is the one that carries the account.
