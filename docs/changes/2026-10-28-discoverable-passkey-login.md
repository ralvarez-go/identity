---
status: done
project: identity
date: 2026-10-28
related: [changes/2026-10-27-account-linking.md, backlog/identity.md]
---

# Sign in with a passkey, no email first

## Why

Passkey sign-in began with `BeginWebAuthnLogin(email)`, so the user had to type an address before the
browser could offer a passkey. The finish step already accepted an empty `expectedUserID`, which
suggested discoverable credentials worked, but they did not: it looked the user up from the
ceremony, and a ceremony with no user has none. The adoption plan listed it (C7) as partly there.

## What changed

- `Service.BeginDiscoverableWebAuthnLogin` / `FinishDiscoverableWebAuthnLogin` on `identity.Service`
  and `auth.Service`: the assertion options name no allowed credential, the browser offers the
  passkeys it holds for the site, and the user is learned from the **user handle** in the signed
  assertion. A handle is the WebAuthn user id the credential was registered with, which identity
  sets to the user's id.
- **User verification is always required** for this flow, whatever `RequireUserVerification` says:
  with no username the passkey is the whole proof, and possession alone must not be enough. A
  passkey with user verification is a complete proof, so no second factor is asked for, as for the
  other passkey login.
- Everything that fails to prove the credential (a handle that names nobody, a handle that does
  not belong to the credential, an unknown credential, a bad signature, garbage) is
  `ErrWebAuthnVerificationFailed`. An account that cannot sign in is told `ErrUserInactive` only
  after the assertion verified, so the endpoint does not reveal which user ids exist or are
  suspended.
- The ceremony is kept like the other login's (store, or signed with an empty user), is single-use,
  and a ceremony begun for a known user cannot be finished as a discoverable one, which would skip
  the credential list that login was limited to.
- `auth.DiscoverableLoginPort` and `auth.UserHandleResolver` are the optional adapter capability;
  `auth/webauthn` implements it with the library's passkey validation. `auth.DiscoverableWebAuthnAuthenticator`
  is the optional capability of the authenticator.
- `webauthn.Config.ResidentKey` (`ResidentKeyPreferred`, `ResidentKeyRequired`) asks authenticators
  at registration for discoverable credentials. Empty keeps the old options. Credentials registered
  without it may not be discoverable, so a deployment turning the feature on should ask users to
  register again, or keep the email flow beside it.
- `identitytest.Passkey` is a software authenticator (ES256, "none" attestation, user verification)
  that makes the registration and assertion responses a browser would, so a consumer can test the
  flow against the real verification with no browser; `NewTestService` now registers with
  `ResidentKeyPreferred`. `identitygin.PasskeyLoginRoutes` mounts the two routes.

## Impact and migration

Additive. Turning it on means setting `ResidentKey` on the adapter and mounting the routes; nothing
changes for the email-first login.

## Not included

- Registration, listing and deletion routes for passkeys in `identitygin`.
- Login hooks: like the email-first passkey login, this one fires no `AfterLogin`.
- Conditional UI (autofill-assisted) specifics: the options are the ones the browser needs, the
  front end chooses how to call `navigator.credentials.get`.
- Backup-eligible flag handling beyond what the library enforces.
