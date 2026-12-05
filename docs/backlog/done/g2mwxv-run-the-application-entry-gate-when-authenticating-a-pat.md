---
title: Run the application entry gate when authenticating a PAT
priority: p2
section: identity
topics:
    - security
---
## Problem

`pat.go:250-304` (`AuthenticatePAT`) never calls `CanEnter`; the lookup checks pool, shared and isolated only. See also item `patr1m`.

## Risk

With a pool that allows pool-scoped PATs, a user never admitted to an invite-only application can pass authentication there.

## Fix

Run the entry check in `AuthenticatePAT` when an application is on the context.

## Done when

A test shows a non-member's PAT refused on an invite-only application.

## Source

Security review of 2026-12-03. Re-read in source by a second pass; not exploited.
