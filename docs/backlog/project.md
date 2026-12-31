---
slug: identity
name: identity
sections:
    - identity
    - diagrams
---

Status 2026-12-31: replaced all 6 `gin.H{...}` responses in `gin/` (`trusteddevices.go`, `auth.go`, `assetlinks.go`) with typed DTO structs (`trustedDevicesResponse`, `statusMessageResponse`, `assetLinksErrorResponse`) and removed unused `keyStatus`/`keyMessage`. Verified: `go test -race ./...` in `gin/` ok; no new lint issues.
