---
title: Refuse service accounts of a suspended pool
priority: p2
section: identity
topics:
    - security
---
## Problem

`servicetokens.go:133-215`: neither `ServiceToken` nor `AuthenticateCaller` checks pool suspension.

## Risk

Client credentials of a suspended tenant keep minting and authenticating.

## Fix

Check that the pool is live in both paths.

## Done when

Both paths are refused for a suspended pool in tests.

## Source

Security review of 2026-12-03. Re-read in source by a second pass; not exploited.
