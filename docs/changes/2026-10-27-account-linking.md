---
status: done
project: identity
date: 2026-10-27
related: [designs/2026-10-27-account-linking.md, adr/0002-accounts-table-for-federated-sign-in.md, adr/0004-oauth-sign-in-trust-model.md, changes/2026-10-27-oauth-sign-in.md, backlog/identity.md]
---

# Account linking for a signed-in user (B2)

## Why

B1 links a provider on its own only when the provider vouches for an email that matches an
existing account. A user who is already signed in had no way to add a provider, remove one,
or see what is linked, and nothing stopped a user from removing their last way in. ADR 0002
also asked for the linked accounts to go when the account does.

## What changed

- `identity.Service.BeginOAuthLink(ctx, claims, provider, returnTo)` starts a link for the
  signed-in user. It needs a fresh session (`auth.ErrStaleSession` beyond
  `Config.FreshSessionAge`) and claims with a user. The user id is kept in the server-held
  ceremony, with a `link` marker.
- `FinishOAuth` finishes it. A link ceremony reads its user from the ceremony, never from a
  cookie, and signs nobody in: the outcome has `Link` and `Linked` set and an empty `Result`,
  and `AfterLogin` does not fire. The state, binding and return-URL rules are the sign-in's. A
  ceremony whose marker contradicts its user (a link with no user, a user with no link) is
  `auth.ErrOAuthStateInvalid`.
- Link rules: an identity linked to another user is `auth.ErrAccountAlreadyLinked` and stays
  with its owner; one already linked to this user is a success; the user must still be active
  (`auth.ErrUserInactive`); the provider's email may differ from the user's or be unverified,
  it is stored as reported and changes nothing about the user.
- `LinkedAccounts(ctx, userID)` returns `[]LinkedAccount` (id, provider, email, verified,
  created and last used), without sealed tokens.
- `UnlinkAccount(ctx, claims, accountID)` needs a fresh session, treats an id that is not the
  user's as `auth.ErrAccountNotFound`, and refuses with the new `auth.ErrLastSignInMethod`
  when it is the only way in.
- `auth.SignInMethods` gains `Accounts` (the number of linked accounts) and `Total()` (password
  plus passkeys plus accounts), which the guard compares with one.
- `DeleteWebAuthnCredential` has the same guard, as ADR 0002 section 4 said it should: a user
  with no password and no linked account cannot delete their last passkey.
- `DeleteAccount`, `DeleteAccountFresh` and `AdminDeleteUser` remove the user's linked
  accounts after the sessions are revoked and before the soft delete, so a provider subject is
  not left taken by a deleted user. A failure stops the erase with the user intact and a
  retry finishes it; it works with OAuth off, as long as `Deps.Accounts` is set. A hook that
  vetoes the delete leaves the links alone, since the cleanup runs after the hooks.
- `identitytest.WithoutAccounts` builds a service with no account store.

## Impact and migration

Additive, with one behavior change: `DeleteWebAuthnCredential` can now return
`auth.ErrLastSignInMethod`, and only for a user with no password and no linked account, which
no user could be before OAuth sign-up existed. Consumers that expose passkey deletion should
map the error (409). `LinkedAccounts` and `UnlinkAccount` return `auth.ErrUnsupported` when no
account store is wired.

## Not included

- The routes for list, link and unlink, and the response mappings: `identitygin`, in the
  backlog.
- Hooks on link and unlink.
- Removing the password as a way in.
- Atomicity of the guard: it is a read before the write, so two removals racing each other
  can both pass, as with `ProtectLastAdmin`. The deletion cleanup is idempotent instead.
