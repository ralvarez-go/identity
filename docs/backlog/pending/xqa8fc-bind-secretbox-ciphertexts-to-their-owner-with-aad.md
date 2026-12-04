---
title: Bind SecretBox ciphertexts to their owner with AAD
priority: p3
section: identity
topics:
    - security
---
## Problem

`auth/totp/secretbox.go:74,95` seals with nil AAD.

## Risk

Anyone with database write access in a pool can move a sealed secret to another user.

## Fix

Use purpose, pool and user as AAD in a new versioned format that still reads old values.

## Done when

A moved ciphertext fails to open; existing values migrate.

## Source

Security review of 2026-12-03. Single review pass, source-traced; confirm before fixing. Not exploited.

Give the new format a defined scheme label, per ADR 0012.
