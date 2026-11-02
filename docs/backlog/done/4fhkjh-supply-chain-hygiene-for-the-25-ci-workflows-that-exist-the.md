---
title: 'Supply-chain hygiene for the 25 CI workflows that exist (the 23 template ones plus `identitygin`''s and `identityclient`''s)'
priority: p3
section: identity
topics:
    - global
---

every `uses:` pinned to a commit with the release in a comment (`actions/checkout` v4.4.0, `actions/setup-go` v5.6.0, `golangci/golangci-lint-action` v7.0.1), and the standard `.actrc` (`catthehacker/ubuntu:act-latest` on `linux/amd64`) in the 22 repos that lacked it, so a local `act` run matches. `identityotel` still has no workflow (needs identity v3); `web/ui` was already pinned and the other web repos wait for their package manager
