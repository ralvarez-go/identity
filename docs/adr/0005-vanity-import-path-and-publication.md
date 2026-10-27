---
adr: 5
status: proposed
date: 2026-10-27
project: global
---

# Publish the Go libraries under a vanity import path on an owned domain

## Context

The libraries (`identity`, `identitygin`, `identityclient`, `ratelimit`, `ginkit`, `mcpkit`,
`pgkit`, `email`, `restkit`, `corekit` and the rest of the ecosystem) are private and import each
other as `github.com/ralvarezdev/<name>`. The owner wants to publish them, possibly under a GitHub
organization, and intends to keep the domain `ralvarez.dev` for years.

Facts that shape the decision:

- A Go module path is what every consumer writes in an import. Moving a repository to another GitHub
  account changes it, and GitHub's redirects do not help: `go` fails with "module declares its path as
  X but was required as Y". Changing the path later means rewriting every import in every module and
  every consumer again.
- Today the path change is already unavoidable if the libraries move accounts, and the pending
  release decision (`identity.New` changed signature, which a v2 tag cannot carry under semantic
  import versioning, see the options-constructor change record) also forces consumers to touch their
  imports. One migration can serve both.
- `identity` and the other libraries depend on private modules (`email`, `pgkit`, `ratelimit`,
  `corekit`), so none of them can be built by anyone else until the whole set is public.
- A vanity path (`go.ralvarez.dev/<module>`) is served by a page that carries a `go-import` meta tag
  naming the real repository. The domain then decides where each new version resolves, and the
  GitHub account or organization stops being visible to importers.

## Options considered

- **Keep `github.com/ralvarezdev/...`** — free, the common choice for personal projects, nothing to
  operate. Any later move of a repository breaks every import again.
- **Move to a GitHub organization and keep `github.com/<org>/...`** — a neutral home for several
  maintainers, but the path still changes now and again if the organization is ever renamed or
  replaced.
- **A vanity path on an owned domain, `go.ralvarez.dev/<module>`** — one migration, independent of
  where the code is hosted. Costs the domain, one DNS record and a small service, and makes the
  domain a permanent dependency: if it lapses, new versions stop resolving (published ones stay in
  the module proxy).
- **Serve the meta tags by convention (any first path segment is a repository)** — nothing to edit to
  add a module, but it also resolves repositories that were never meant to be public.
- **Serve them from an explicit allowlist** — one line to add a module, and nothing resolves that is
  not listed.

## Decision

1. The libraries are published under `go.ralvarez.dev/<module>` (for example
   `go.ralvarez.dev/identity`), one entry per module (a directory with a `go.mod`), never per
   subpackage. The owner has committed to keeping `ralvarez.dev` for years.
2. The meta tags are served by one Cloudflare Worker behind a single `CNAME` for `go`, driven by an
   explicit allowlist of module names that maps each to its repository. It runs on the free plan (100,000
   requests a day at the time of writing; verify before relying on it), and a module is added with one
   line and a deploy. The page is only needed for `?go-get=1`; a browser is redirected to
   pkg.go.dev.
3. The domain is protected as the supply-chain anchor it becomes: automatic renewal paid for several
   years, registrar lock, two-factor authentication, DNSSEC when the registrar supports it, and a
   second recovery contact.
4. Only modules other projects import get a vanity path (the libraries and clients). Applications and
   services that nobody imports (`finance`, `ralvagym`, the notifier service) do not need one.
5. The path change ships together with the major-version decision for `identity` so consumers migrate
   once. The version number the new path starts with is not decided here (see below).
6. Nothing is made public until the whole dependency closure of a published module is public, the
   documentation no longer names private projects, and the git history has been scanned for secrets.
7. Whether the repositories live in a personal account or in an organization, and the organization's
   name, is a separate decision with no effect on any import. `ralvarez-go` is the recommended name
   if one is created (free on GitHub when checked on 2026-10-27).

## Consequences

- Every module's `module` line and every import change once, in dependency order (`corekit`, then
  `email`, `pgkit`, `ratelimit`, `restkit`, then `ginkit`, `mcpkit`, `identity`, then `identitygin`,
  `identityclient`, then the applications). Old tags stay valid under the old path; consumers cannot
  upgrade across the change without editing their imports, which is the point of doing it once.
- A new path starts a new module for versioning purposes. Two ways to number it are open: continue as
  `go.ralvarez.dev/identity/v3` at v3.0.0 (a clear signal of the break, and it matches the `New`
  change), or start at `go.ralvarez.dev/identity/v2` and v2.16.0, which is valid because no one
  imports that path yet but is confusing next to the old v2 tags. The first is recommended; the owner
  decides, and this record is accepted once the number and the item below are settled.
- The Worker is a small piece of infrastructure to keep alive; the static alternative (a page per
  module on GitHub Pages) has nothing running but needs a change per module.
- Importers' `GOPRIVATE` and credentials are needed for any module that stays private behind a vanity
  path; the meta page reveals only the repository URL.
- The public repositories need what a public security library needs: a `SECURITY.md` with a reporting
  channel, `CONTRIBUTING` and a code of conduct (once in an organization's `.github` repository), a
  statement that the code is maintained by one person and has not been audited, a short threat model
  and, linked from the README, the dated comparison with Better Auth that shows which features were
  adopted from its documentation (no code was copied).
- To decide before accepting this record: the first version number of the new path, whether to create
  the organization, whether the notifier is a service or a library, and whether to mention AI
  assistance in the README.
