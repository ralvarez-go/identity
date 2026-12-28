---
title: Add non-MCP app/API OAuth scope constant alongside ScopeMCP
priority: p2
section: identity
topics:
    - oauth
    - android
related:
    - a consumer backlog item
---
`oauth/model.go` only defines `ScopeMCP`, `ScopeMCPRead`, `ScopeMCPWrite`, and
`ScopeOfflineAccess`. First-party mobile/desktop OAuth 2.1 clients calling an app's REST API should
not advertise MCP scopes.

Work:
1. Confirm the canonical first-party API scope name (e.g. `ScopeAPI = "api"` or `ScopeApp = "app"`).
2. Export the constant from `oauth/model.go` so the app and consumer apps share one definition.
3. Update docs/examples if needed; keep `defaultScopes` backward-compatible for existing MCP
   resources.

## Progress (2026-12-18)

Implemented (uncommitted, not tagged/published):
- Exported `ScopeAPI = "api"` in `oauth/model.go` (kept `defaultScopes` unchanged for existing MCP
  resources).
- Exercised by `oauth/oauth_revoke_test.go`.
- Remaining: commit/tag/publish new `identity/v3` release.
