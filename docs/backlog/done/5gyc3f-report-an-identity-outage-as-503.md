---
title: Report an identity outage as 503
priority: p2
section: identity
---
## Why

a consumer backlog item returns its own `ErrUnavailable`, which does not wrap `auth.ErrUnavailable`, and `gin` RequireAuth
answers 500 for either. Two consumer apps carry an `outageProbe` workaround; the third has none.

## Work

The client wraps the library sentinel; `gin` answers 503 for it. Additive.

## Done when

The two probes are gone and an outage is a 503 in the three applications.

## Progress 2026-12-17

- Library half done (identity `gin`, uncommitted): `RequireAuth` answers 503 for a failure wrapping
  `auth.ErrUnavailable`, before `WithInternalError` runs, on both credential paths. Tests:
  `TestRequireAuth_OutageIsServiceUnavailable`, `TestRequireAuth_OutageBypassesInternalError`.
  gin CHANGELOG `[Unreleased]`. `go test ./...` and `golangci-lint` green in the gin module.
- Client half done (the app's `client` package, uncommitted): `connectrpc.ErrUnavailable` now wraps
  `auth.ErrUnavailable` (`TestErrUnavailableWrapsAuthSentinel`); `client.IsUnavailable` already
  matched both, so nothing else changes. Client module tests and lint green.
- Remaining (release chain, owner): publish `identity/gin` and a consumer client module, bump the apps,
  then delete the `outageProbe` from one app's `internal/api/middleware/auth.go` and the other app's
  `internal/api/middleware/auth.go`. The third app needs no code change — it picks up the 503 from the
  bumped `gin`. Until the apps bump, the probes must stay: the pinned old client still returns the
  unwrapped sentinel, which the new `gin` cannot recognize.
- Committed 2026-12-17: identity `18e97c7` (`feat(gin): answer 503 on an identity outage`),
  the app `d22e2a8` (`fix(client): wrap the auth unavailable sentinel`). The release chain above
  is still the owner's.

## Progress 2026-12-18

Rollout complete; both probes gone, outage is a 503 in all three applications.

- Published: identity `gin/v0.14.0` (`e3db3b1`), the consumer client module `client/v0.30.1` (`e825099`).
- one app `36da155c` (`fix(auth): drop the identity outage probe`): `outageProbe` deleted,
  `identitygin.RequireAuth` mounted directly; pushed.
- the other app `0eb2b65` (same subject): `outageProbe` deleted, 503 now native;
  it keeps its RFC 9457 bodies via `identitygin.WithProblem()`; pushed.
- the third app `c502de3`: bumped the identity gin and the consumer client modules;
  no probe existed, it picks up the 503 from the bumped gin; pushed.
