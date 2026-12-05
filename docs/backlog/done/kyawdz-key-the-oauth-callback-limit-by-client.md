---
title: Key the OAuth callback limit by client
priority: p3
section: identity
topics:
    - security
---
## Problem

`oauth.go:420`, `flowlimit.go:127`: one bucket per provider and pool.

## Risk

When the flow limit is configured, anyone can exhaust it and block social sign-in.

## Fix

Key the bucket by client IP.

## Done when

One client cannot exhaust another's budget.

## Source

Security review of 2026-12-03. Single review pass, source-traced; confirm before fixing. Not exploited.
