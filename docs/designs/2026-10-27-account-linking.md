---
status: active
project: identity
date: 2026-10-27
related: [adr/0002-accounts-table-for-federated-sign-in.md, adr/0004-oauth-sign-in-trust-model.md, designs/2026-10-27-oauth-relying-party.md, plans/2026-10-26-better-auth-adoption.md, reviews/2026-10-27-identitygin-audit.md]
---

# Account linking for a signed-in user (B2)

A signed-in user links a provider to their account, lists what is linked, and unlinks it, and
no operation may leave the user with no way to sign in. B1 already links automatically on a
provider-verified email and already guards the pending-user takeover; this design adds the
explicit half, and the deletion cleanup ADR 0002 §6 asks for.

## Approach

Linking reuses the B1 flow and its ceremony; only who starts it, and what the finish step does,
differ.

1. `BeginOAuthLink(ctx, claims, provider, returnTo)` starts the flow for the user in `claims`.
   It requires a fresh session (`auth.RequireFresh`, `Config.FreshSessionAge`), because a link
   is a new way to sign in: a stolen session that could attach the attacker's provider would keep
   the account after the session expires, the same reason the audit asked for freshness on email
   change. The user id goes into the server-held ceremony (the `userID` the `CeremonyStore`
   already stores), together with a `link` marker, and the state gets its own prefix.
2. The callback is the same URL and the same `FinishOAuth`. It reads the user from the
   ceremony, never from a cookie (the cookies are `SameSite=Strict` and the audit forbids
   relying on them there). A link ceremony does not sign anyone in: `FinishOAuth` exchanges the
   code, links the identity to the ceremony's user and returns an `OAuthOutcome` with `Link`
   true and an empty `Result`. The browser binding token still applies.
3. Linking rules at the finish step:
   - the identity is linked to another user: `auth.ErrAccountAlreadyLinked`, nothing moves;
   - it is already linked to this user: success, idempotent;
   - otherwise it is linked. The provider's email need not match the user's and need not be
     verified: the user proved who they are with a fresh session and the provider proved the
     subject, which is all a link needs. The account keeps `email_verified` as the provider
     reported it, and nothing the provider says about the email is used to change the user;
   - the user must still be active (`auth.ErrUserInactive` otherwise).
4. `UnlinkAccount(ctx, claims, accountID)` requires a fresh session and refuses, with the new
   `auth.ErrLastSignInMethod`, when the account is the user's last way in. An id that is not the
   user's own is `auth.ErrAccountNotFound`.
5. `LinkedAccounts(ctx, userID)` returns a safe view for account settings: id, provider, email,
   whether the email is verified, and when it was created and last used. Sealed tokens never
   leave the store.
6. The last-method guard counts the ways in: the password (set or not), each passkey and each
   linked account. `auth.SignInMethods` gains `Accounts` (the number of linked accounts;
   `Providers` stays the distinct provider codes) and a `Total()` helper. The guard is a read
   before the write, so two concurrent removals can both pass; it is documented as best-effort,
   as `ProtectLastAdmin` is.
7. ADR 0002 §4 also says deleting a credential is refused when it would leave no way in, and
   `DeleteWebAuthnCredential` has no guard today. It gets the same one, so a user with no password
   and no linked account cannot delete their last passkey. That is new for those users only: a
   user with a password is unaffected.
8. Deleting an account removes its linked accounts first (ADR 0002 §6): the use case that
   erases an account lists the user's accounts and deletes each, after the sessions are revoked
   and before the user is soft-deleted, so a failed deletion leaves an account that is still
   whole apart from links, and a retry finishes the job. It runs for `DeleteAccount`,
   `DeleteAccountFresh` and `AdminDeleteUser`, and does not depend on OAuth being enabled
   (`Deps.Accounts` is enough).

## Components and interfaces

- `auth`: `ErrLastSignInMethod`; `SignInMethods.Accounts` and `Total()`; a ceremony `Link`
  marker is internal to the root (the ceremony payload), so no new port.
- Root `identity`: `BeginOAuthLink`, `UnlinkAccount`, `LinkedAccounts` (and the `LinkedAccount`
  view), `OAuthOutcome.Link`, the shared guard used by unlink and `DeleteWebAuthnCredential`,
  the cleanup step in the erase path, and a `Service.accounts` field set from `Deps.Accounts`
  whether or not OAuth is on. No port changes: `AccountStore` already lists and deletes.
- `identitytest`: nothing new beyond what B1 added; the fake provider drives link flows.
- `identitygin` (separate repo, not in this change): the three routes and the 409 and 403
  mappings, tracked in the backlog.

Build order, one commit each: `SignInMethods.Accounts`, `Total()` and `ErrLastSignInMethod`;
the guard on `DeleteWebAuthnCredential`; `LinkedAccounts` and `UnlinkAccount`;
`BeginOAuthLink` and the link branch of `FinishOAuth`; the deletion cleanup; docs.

## Risks

- A stolen session attaches the attacker's provider — a fresh session is required to begin a
  link and to unlink.
- Login CSRF in the link flow (the victim is made to link the attacker's provider) — the same
  single-use ceremony and browser binding as sign-in, plus the ceremony's user must be the
  session's user at the start.
- Locking a user out — the guard, on unlink and on the last passkey; best-effort under
  concurrency.
- Taking an identity from its owner — a linked subject is never moved
  (`ErrAccountAlreadyLinked`); unlinking first is the owner's explicit act.
- Orphaned links after deletion — removed before the user, idempotent on retry.
- Orphaned links if `AccountStore` is not wired — nothing to clean when `Deps.Accounts` is nil.

## Decisions

Settled on 2026-10-27 with the owner; the proposals above were accepted as written:

- `DeleteWebAuthnCredential` gets the last-method guard (ADR 0002 section 4). It affects only a
  user with no password and no linked account, who can no longer delete their last passkey.
- A link may use a provider email that differs from the user's, or one the provider did not
  verify; the account keeps `email_verified` as reported.
- Beginning a link needs a fresh session, and so does unlinking.
- `FinishOAuth` finishes both flows, with `OAuthOutcome.Link` telling them apart, so a provider
  needs one callback URL registered.
- On deletion the linked accounts are removed before the soft delete.

## Out of scope

- The routes, and mapping `ErrLastSignInMethod`, `ErrAccountAlreadyLinked`, `ErrAccountNotFound`
  and `ErrStaleSession` to responses: `identitygin`, tracked in the backlog.
- Hooks on link and unlink: add them when a consumer names one.
- Moving an identity from one user to another: unlink first, as the owner.
- Removing the password as a method: not part of this change.
