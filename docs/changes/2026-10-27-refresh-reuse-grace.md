---
status: done
project: identity
date: 2026-10-27
related: [backlog/identity.md, changes/2026-10-27-session-freshness.md]
---

# A grace window for refresh tokens used twice at once

## Why

The backlog asked whether two tabs refreshing the same token at the same moment are told
apart from token theft, and whether a session has an idle or absolute lifetime. Neither had
been checked.

## What was found

- **Parallel refresh.** Presenting a refresh token that was already rotated is token theft:
  every session of the user is revoked. There was no tolerance, so the second of two
  simultaneous refreshes (two tabs, or a retry after a lost response) signed the user out of
  every device. The same happened to the loser of a true race inside `RotateRefreshToken`.
- **Lifetimes.** Each rotation issues a token with a fresh expiry, so a session unused for the
  refresh TTL dies: that is the idle limit. `auth.Config.MaxSessionAge` is the absolute limit,
  measured from the session's first token; it already existed and defaults to unlimited. No new
  parameter is needed there.

## What changed

- `auth.Config.RefreshReuseGrace` (zero by default, so nothing changes until it is set). A
  rotated token presented again within the window gets the new `auth.ErrTokenRotated` and
  nothing is revoked; the client retries with the refresh token its cookie now holds. Past the
  window the old behavior applies: `auth.ErrTokenReuse` and every session revoked. The window
  covers both paths: a token already rotated when read, and the loser of a concurrent rotation.
- The replayed token never mints a pair inside the window, so a thief gains nothing from it;
  the cost is that the theft response is delayed by at most the window. A few seconds is
  enough for the tab case.
- The documentation of `MaxSessionAge` now states both lifetimes.

## Impact and migration

Additive and off by default. A consumer that turns it on must treat `auth.ErrTokenRotated` as
a retryable 401 (`identitygin` maps it to 401). It is a separate error from `ErrTokenReuse`
on purpose, so a client can retry the one and sign out on the other.

## Not included

- Returning the winner's new pair to the loser: only hashes are stored, so the raw token
  cannot be handed out again.
- A default value for the window.
