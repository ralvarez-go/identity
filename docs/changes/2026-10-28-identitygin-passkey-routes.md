---
status: done
project: identitygin
date: 2026-10-28
related: [changes/2026-10-28-passkey-login-hooks.md, changes/2026-10-28-discoverable-passkey-login.md, backlog/identity.md]
---

# Passkey management routes; the passkey logins fire the hooks

## Why

`identity` has had the whole WebAuthn surface for a while — begin and finish a registration, list
the credentials, delete one — and `identitygin` only mounted the usernameless **sign-in**. An
application on this adapter could not let a user enroll a second passkey, see what is registered or
remove a lost one without writing the four handlers itself, which is exactly the glue this module
exists to own. The same sign-in also skipped `identity.WithAfterLogin`, so a deployment auditing
sessions from the hook never saw passkey logins (recorded separately in
[the hook change](2026-10-28-passkey-login-hooks.md)).

## What changed

- `identitygin.PasskeyRoutes{Enrollment, Management, Options}.Register(group)` mounts:
  - `POST /passkeys/registration` → 200 `{"options","ceremony"}`, the options for
    `navigator.credentials.create()` and the ceremony to send back;
  - `POST /passkeys/registration/finish` → `{"ceremony","credential"}`, 204 on success;
  - `GET /passkeys` → 200 `{"passkeys":[{"id","created_at","transports"}]}`;
  - `DELETE /passkeys/:id` → 204, idempotent for an id the user does not have.
- The registration finish uses `FinishWebAuthnRegistrationFor`, so the ceremony must belong to the
  authenticated user; the deprecated unbound `FinishWebAuthnRegistration` is not used.
- The list exposes only what a settings page shows. The public key, the signature counter and the
  attestation type stay on the server, and the slice is never nil (an empty list is `[]`).
- The two service slices keep the interface-bloat rule honest: `PasskeyEnrollment` (begin, finish)
  and `PasskeyManagement` (list, delete), both satisfied by `*identity.Service`.
- `sessionClaims(c, opts)` is now the one place that reads the claims `RequireAuth` stored and
  answers 401 when it did not run; `AccountRoutes` uses it too.
- The login finish and the registration finish share `passkeyOptionsBody` and
  `passkeyCredentialBody` instead of an anonymous struct each.

## Impact and migration

Additive: a consumer that does not mount `PasskeyRoutes` is unaffected. Mount it behind
`RequireAuth`, `RequireSession` (a personal access token must not manage sign-in methods),
`RejectImpersonation` (identity guards these by user id, so it cannot refuse an impersonation
itself) and `RequireSameOrigin`. Deleting the last way in is a 409
(`auth.ErrLastSignInMethod`); a credential or ceremony of another user is a 401.

## Not included

- Requiring a *fresh* session to enroll or delete a passkey. identity does not demand one here, and
  the adapter has no fresh-session middleware; a deployment can ask for it at the edge.
- A name or label per passkey (identity stores none), and a "last used" timestamp.
- Conditional UI specifics for the registration prompt; the browser decides how to render the
  options.
