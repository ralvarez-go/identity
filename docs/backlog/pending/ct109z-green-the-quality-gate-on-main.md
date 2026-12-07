---
title: Green the quality gate on main
priority: p2
section: identity
topics:
    - tooling
---
`task check` is red on main and was red before the security work, so no step after `lint` runs.

- 25 lint findings (wrapcheck 21, golines 2, ireturn 1, misspell 1), the identical set to
  `origin/main`.
- `scripts/check-no-oneline-functions.sh` and its two siblings are mode 644, so `check:style`
  cannot execute them.
- `task scan` stops at `mise ERROR No version is set for shim: govulncheck`; running
  `go run golang.org/x/vuln/cmd/govulncheck@latest ./...` by hand reports no vulnerabilities.

Re-checked 2026-12-07: `lint:doccheck`, `align:check`, `sqlc:check`, `diagrams:check` and
`arch:check` pass, so only the three items above stand between main and a green gate.
