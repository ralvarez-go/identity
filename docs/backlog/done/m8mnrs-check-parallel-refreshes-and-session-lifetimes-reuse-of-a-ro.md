---
title: 'Check parallel refreshes and session lifetimes'
priority: p2
section: identity
topics:
    - identity
---

reuse of a rotated token revoked every session with no tolerance, so `Config.RefreshReuseGrace` (off by default, `ErrTokenRotated`) was added; the idle limit is the refresh TTL and the absolute one `MaxSessionAge`, which already existed

change: [refresh reuse grace](../../changes/2026-10-27-refresh-reuse-grace.md)
