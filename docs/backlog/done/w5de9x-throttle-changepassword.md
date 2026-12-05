---
title: Throttle ChangePassword
priority: p3
section: identity
topics:
    - security
---
## Problem

`account.go:33-52` has no attempt limiter.

## Risk

A stolen access token allows unlimited guesses of the current password.

## Fix

Use the attempt limiter keyed by user.

## Done when

Repeated failures are refused.

## Source

Security review of 2026-12-03. Single review pass, source-traced; confirm before fixing. Not exploited.
