---
title: '(Parked: identity stays private for now) Finish the public-readiness work for identity.'
priority: p1
section: identity
topics:
    - identity
---

Drafted and pushed (`e06f926`): `SECURITY.md` and `CONTRIBUTING.md`, the Better Auth acknowledgement in the README. Still open: the reporting contact in `SECURITY.md` (a placeholder until you choose it); a generic threat model (the one in `docs/designs/` covers tenant isolation only); generalize the docs that name private projects (`finance`, `ralvagym`, the notifier); the full history scan found 6 generic-API-key matches, all in `_test.go` fixtures (`auth/backup_rotation_test.go`, `auth/jwt/keyed_test.go`, `pat/token_test.go`), to be confirmed against real deployments; an SBOM and signed tags if third parties will consume it

adr: [ADR 0005](../../adr/0005-vanity-import-path-and-publication.md)
plan: [publish the ecosystem](../../plans/2026-10-27-publish-the-ecosystem.md)
