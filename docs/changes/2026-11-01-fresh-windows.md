---
status: done
project: identity
date: 2026-11-01
related: [changes/2026-10-27-session-freshness.md, backlog/identity.md]
---

# A freshness window per sensitive action

## Why
The session-age decision the consumers were waiting on. The check was one global `Config.FreshSessionAge` (15 minutes) for
every fresh action, so a deployment could not allow a longer window for TOTP disable than for account deletion, or the reverse,
without changing both.

## What changed
- `Config.FreshAgeTOTPDisable`, `Config.FreshAgeEmailChange` and `Config.FreshAgeDeleteAccount`. Zero inherits
  `Config.FreshSessionAge`; a negative value disables the check for that action (the same meaning as for the shared field).
- `DisableTOTPFresh`, `RequestEmailChangeFresh` and `DeleteAccountFresh` read their own window. Linking, unlinking,
  impersonation and the OAuth link still read `Config.FreshSessionAge`.
- Defaults: `setDefaults` copies the resolved shared age into any unset window, so each window is 15 minutes unless
  configured. No runtime branch decides the inheritance.

## The value
The default is 15 minutes for all three, which is the value the code already used. Changing it is a deployment setting now,
not a code change. The owner chose "configurable"; the number is still the owner's to set.

## Checked
- `freshness_window_test.go`: an unset window inherits the shared age; a per-action window overrides it in both directions;
  a negative window disables the check for that action only; the defaults resolve to the shared default.
- `go test -count=1 -p 1 ./...` and `task check` pass in `identity`.
- A test file named `*_windows_test.go` is ignored by Go on Linux: the `_windows` suffix is a build constraint. The file is
  named `freshness_window_test.go` for that reason.

## Consumers
The consumer projects (`ralvagym`, `finance-platform-bus`, `ralvagym-bus`) still need to call the `*Fresh` methods with the
claims of a validated access token. That is their work, in their repositories, and is not done here.
