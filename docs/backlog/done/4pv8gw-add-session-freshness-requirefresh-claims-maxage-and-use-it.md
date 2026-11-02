---
title: 'Add session freshness: `RequireFresh(claims, maxAge)`, and use it for TOTP disable and account deletion instead of re-asking the password'
priority: p2
section: identity
topics:
    - identity
---

needs an `auth_time` claim that no token carries yet

plan: [adoption plan, A5](../../plans/2026-10-26-better-auth-adoption.md)
change: [session freshness](../../changes/2026-10-27-session-freshness.md)
