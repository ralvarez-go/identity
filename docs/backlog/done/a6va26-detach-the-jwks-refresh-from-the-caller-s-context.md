---
title: Detach the JWKS refresh from the caller's context
priority: p3
section: identity
topics:
    - security
---
## Problem

`auth/jwt/jwksclient.go:97-138` sets `fetchedAt` before fetching, on the caller's context, holding the mutex.

## Risk

A request with an unknown `kid` that disconnects blocks the refresh for `MinRefresh`; a slow fetch stalls validation.

## Fix

Fetch on a detached context with its own timeout, single-flight, outside the lock.

## Done when

A cancelled caller does not abort the refresh.

## Source

Security review of 2026-12-03. Single review pass, source-traced; confirm before fixing. Not exploited.
