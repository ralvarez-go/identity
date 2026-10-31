---
status: done
project: identity
date: 2026-10-31
related: [adr/0005-vanity-import-path-and-publication.md, changes/2026-10-30-cli-audit.md]
---

# The module path moves to `go.ralvarez.dev/identity/v3`

## Why

The breaking changes since v2.15.0 (`identity.New` takes `Deps` and options, the deprecated forms are removed, `migrate.Up`
and `Status` take slices, the password throttle takes the IP) cannot ride on a v2 tag under semantic import versioning.
ADR 0005 puts the libraries under a vanity path on `ralvarez.dev`, and the path change breaks every import anyway, so the
major bump and the new path are one migration for the consumers.

## What changed

- The module line is `module go.ralvarez.dev/identity/v3`, and every import of the module's own packages follows it: 338
  tracked files, the Go sources, `go.mod`, `README.md`, `sqlc.yaml` (the generated-code imports), `Taskfile.yml` (the
  `goimports -local` prefix) and `.golangci.yml`/`.golangci.test.yml` (the local prefixes).
- `task fmt` regrouped the imports under the new local prefix. The `CHANGELOG.md` history keeps the old path, because a
  released entry describes what was released.
- Checked on this change: `go build ./...` and `go vet ./...` pass; `task check` exits 0 (the govulncheck findings are in
  dependencies the code does not call); `go test -p 1 ./...` passes every package except `migrate` in the full run,
  where the Postgres containers missed their readiness deadline under load (`wait until ready: ... context deadline
  exceeded`); `go test -p 1 -count=1 ./migrate/` run alone passes.

## Not done

- **No tag and no push.** `go.ralvarez.dev` does not resolve yet (no DNS record on 2026-10-31): the Cloudflare Worker and
  the `CNAME` of ADR 0005 step 2 do not exist, so no consumer can fetch the path. Tagging before that would publish a
  version nobody can import.
- **ADR 0005 stays `proposed`.** The path and the major version are applied; the account or organization, the notifier
  and the README's AI mention are still the owner's decisions.
- **The dependencies keep their paths.** `github.com/ralvarezdev/email`, `pgkit` and `ratelimit` (and `corekit` and
  `repokit` as indirect requirements) are unchanged. ADR 0005 orders their migration before this module's, and they are
  private, so the module cannot be built by anyone outside the owner's machines until they are public.
- **The consumers are untouched.** finance-platform, ralvagym, repuestos-edge-insiders, identity-service,
  notifier-service and the two `-bus` modules import the v2 path; `identitygin` pins v2.13.0. Each adopts the new path in
  its own repository.
- **The release steps:** rename `## [Unreleased]` to `## [3.0.0]`, run `apidiff` against v2.15.0 again, then
  `task tag VERSION=3.0.0`, once the domain resolves and the decisions above are made.
