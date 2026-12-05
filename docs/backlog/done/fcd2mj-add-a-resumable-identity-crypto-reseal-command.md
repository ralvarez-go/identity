---
title: Add a resumable identity crypto reseal command
priority: p3
section: identity
topics:
    - security
    - post-quantum
blocked_by:
    - zm4976
---
## Why

`TOTPSealer.Reseal` works per value; no command or bulk job running it was found. The AAD format change needs one.

## Work

`identity crypto reseal`: batched and resumable, with a dry run, safe against concurrent writes, covering TOTP secrets and stored OAuth tokens in every pool. Fail without rewriting on an unknown key version.

## Done when

After a run, status reports nothing on old key versions; an interrupted run resumes.

## Source

identity ADR 0012 (crypto agility and post-quantum adoption, proposed).

## Progress 2026-12-04

Sealed secrets are now bound to their owner (`xqa8fc`). Moving existing values is left here: the command
must use `auth.TOTPSealer.ResealFor` with the pool and user of each row (and `PurposeOAuthTokens` for
linked accounts), never `Reseal`, which neither reads nor writes the bound scheme.
