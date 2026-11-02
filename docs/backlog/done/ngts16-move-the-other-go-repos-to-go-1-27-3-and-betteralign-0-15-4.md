---
title: 'Move the other go repos to Go 1.27.3 and betteralign 0.15.4 in their `mise.toml` (22 repos, one local commit each'
priority: p2
section: identity
---

`identityclient` stays excluded). `task check` passes where it exists; `connectrpckit`, `contracts`, `notifierclient` and `protokit` have no `check` and pass `task lint`; `ports` has no Go packages, so only the pin changed. GO-2026-5932 remains advisory-only and unimported.
