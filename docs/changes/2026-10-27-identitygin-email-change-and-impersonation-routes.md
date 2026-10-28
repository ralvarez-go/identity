---
status: done
project: identity
date: 2026-10-27
related: [changes/2026-10-27-impersonation.md, changes/2026-10-27-email-change-hardening.md, backlog/identity.md]
---

# identitygin: the email-change and impersonation routes

## Why

`RequestEmailChangeFresh`, `Impersonate` and `EndImpersonation` existed as use cases with no
HTTP surface, so no consumer could use them, and `identitygin.Audit` would have recorded an
administrator's requests under the user they were impersonating.

## What changed

- `EmailChangeRoutes`: the request route (signed in, fresh session, an impersonation is a 403)
  and the public confirmation route, which clears this browser's cookies because every session
  ends with the change.
- `ImpersonationRoutes`: start writes the impersonation token as the **access cookie only**,
  leaving the administrator's refresh cookie; end revokes the token and clears the access
  cookie, so the administrator's next refresh restores their own session. A refresh while
  impersonating also ends it. The token is never in the response body.
- `Audit` attributes a request under an impersonation token to the administrator and names
  the user in the detail `impersonating`; start and end carry the target and the reason.
- Tested end to end: a real `identity.Service` over `identitytest`'s in-memory stores behind
  the real routes and middleware, including the audit trail, the mails and the cookies.

## Impact and migration

Additive, except that `Audit` records another actor for requests under an impersonation token,
which did not exist before this release. The start route is not gated by this module: mount a
permission check on it, since identity does not know which role may impersonate.

## Not included

- A same-browser guard that ends an impersonation when the administrator signs out elsewhere.
- Showing a banner in the UI while impersonating; the front end can read `/me` and the
  `Actor`.
