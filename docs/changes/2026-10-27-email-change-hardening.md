---
status: done
project: identity
date: 2026-10-27
related: [changes/2026-10-27-session-freshness.md, reviews/2026-10-27-identitygin-audit.md, backlog/identity.md]
---

# Email change needs a fresh session and tells the old address

## Why

`RequestEmailChange` took only a user id. A stolen session could point the account at the
attacker's mailbox, confirm the link there and then reset the password, and the owner was never
told: the audit of `identitygin` flagged it. The password and TOTP steps already authorize
with a fresh session or the current password; the email change did neither.

## What changed

- `Service.RequestEmailChangeFresh(ctx, claims, newEmail)` authorizes with the access token's
  `auth_time`, like `DisableTOTPFresh` and `DeleteAccountFresh`: `auth.ErrStaleSession` beyond
  `Config.FreshSessionAge`, and a token without `auth_time` is stale. A stale request records
  nothing, mails nobody and issues no token. `RequestEmailChange` stays and is deprecated.
- Both entry points now notify the account's **current** address: one notice when the change is
  requested (before the token mail, so the owner can react while it is unconfirmed) and one
  when it is confirmed. A notice names the other address and carries no token or link.
- The notices are an optional composer capability, `EmailChangeNoticeComposer`
  (`EmailChangeRequested`, `EmailChanged`), with a context-aware variant. The default and link
  composers implement it. A composer without it sends the default notices rather than none,
  because a security notice must not vanish silently.
- A notice is best effort: a send failure goes to `Config.MailErrorHook` and never fails the
  request or the confirmation. With `Config.AsyncMail` it runs in the background like the
  other mail.

## Impact and migration

Additive, with one visible effect: an email-change request now sends two mails, the notice to
the old address first and then the token mail to the new one. A test that took the first mail
as the token mail must take the last (`identitytest.Mailer.LastToken` already does). A consumer
should move to `RequestEmailChangeFresh` and map `auth.ErrStaleSession` (401 in `identitygin`).

`ChangePassword` already asks for the current password, so a stolen session alone cannot change
it; no change was needed there.

## Not included

- Binding the confirmation token to the address it was mailed for (a known limitation, noted
  on `RequestEmailChange`).
- A notice on password change or on adding a sign-in method.
