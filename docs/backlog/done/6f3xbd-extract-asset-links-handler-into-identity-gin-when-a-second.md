---
title: Extract Asset Links handler into identity/gin when a second app ships Android
priority: p3
section: identity
topics:
    - passkeys
    - android
related:
    - a consumer backlog item
    - a consumer backlog item
    - lib#2eb122
---
Gated until a second app (for example one of the consumer apps) serves
`/.well-known/assetlinks.json` for Android App Links and Credential Manager passkeys.

Work:
1. Add the `/.well-known/assetlinks.json` path constant and Gin handler to `identity/gin` (since
   `delegate_permission/common.get_login_creds` is passkey-specific), returning `404` JSON when no
   fingerprints are configured and `Cache-Control: public, max-age=3600` when configured.
2. Pair with the shared `config/sections` Android config struct in `go.ralva.dev/lib` (tracked in
   `lib`) and replace the consumer's local `assetLinksHandler`.

## Progress (2026-12-18)

Implemented (uncommitted, not tagged/published):
- Added `gin/assetlinks.go` (`PathAssetLinks`, `AssetLinksNamespace`, typed `AssetLinkRelation`
  enum, `AssetLinkStatement`, `AssetLinkTarget`, `AssetLinksHandler` cloning the slice and returning
  `404` JSON when empty or `200` JSON + `Cache-Control: public, max-age=3600` when configured) and
  `gin/assetlinks_test.go`. Zero new `go.mod` dependencies.
- Verified: `golangci-lint run ./...` clean; `go test -short ./...` (`135` passed).
- Remaining: commit/tag/publish `identity/gin`, then adopt in the app (and the other consumer when ready).
