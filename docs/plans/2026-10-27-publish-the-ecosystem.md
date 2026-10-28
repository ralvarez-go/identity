---
status: draft
project: identity
date: 2026-10-27
related: [adr/0005-vanity-import-path-and-publication.md, backlog/identity.md, changes/2026-10-27-options-constructor.md, reviews/2026-10-26-better-auth-comparison.md]
---

# Publish the Go ecosystem under go.ralvarez.dev

## Scope

In: the Go libraries other projects import (`corekit`, `email`, `pgkit`, `ratelimit`, `restkit`,
`ginkit`, `mcpkit`, `identity`, `identitygin`, `identityclient`, and the rest of the kits found
under `libraries/go` that are imported by more than one project), the vanity import path and its
Worker, the release of `identity` under the new path, and what a public repository needs.

Out: the applications and services nobody imports (`finance`, `ralvagym`, the notifier service),
which stay private and keep their module paths; creating a GitHub organization, which is optional
and independent (see ADR 0005); new features.

## Phases

1. **Decide** — the first version of the new path (recommended `/v3` at v3.0.0), personal account or
   organization and its name, whether the notifier is a service or a library, and whether the README
   mentions AI assistance. Outcome: ADR 0005 accepted.
2. **Domain and Worker** — protect the domain (auto-renewal for years, lock, 2FA, DNSSEC, recovery
   contact), deploy the allowlist Worker behind a `CNAME` for `go`, and prove it from a clean
   directory (`GOFLAGS=-mod=mod GOPROXY=direct go get` of a module that is public for the test).
   Outcome: `go.ralvarez.dev/<module>` resolves.
3. **Prepare for public** — scan the git history of every repository (the working-tree scan in
   `task check` is not enough), generalize the documents that name private projects, add the
   community files and a threat model, write the README attribution to Better Auth linking the
   comparison review, and confirm the changelog sections (the 2.15.0 one was backfilled on
   2026-10-28). Outcome: each repo passes a publication checklist.
4. **Migrate the path** — rewrite `module` and imports in dependency order, update `go.work`,
   Taskfiles and docs, tag each module under its new path, and update the consumers last. Outcome:
   everything builds with `GOWORK=off` against the new paths.
5. **Publish** — flip the repositories to public together, release `identity` under the new path,
   and announce it. Outcome: a stranger can `go get` the ecosystem.
6. **After** — the `identitygin` routes and the other backlog items, and the configurability review
   items.

## Exit criteria

- [ ] ADR 0005 is accepted.
- [ ] `go get go.ralvarez.dev/identity/v3` (or the decided path) works from a clean directory with
      `GOFLAGS=-mod=mod`.
- [ ] No published repository imports a private module or mentions a private project.
- [ ] A history scan of every published repository reports nothing.
- [ ] Each published repository has a license, `SECURITY.md`, `CONTRIBUTING`, a code of conduct and a
      README that states it is single-maintainer and unaudited.
- [ ] The domain is on automatic renewal for several years with the registrar lock and 2FA on.
