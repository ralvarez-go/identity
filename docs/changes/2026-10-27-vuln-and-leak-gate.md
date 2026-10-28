---
status: done
project: identity
date: 2026-10-27
related: [backlog/identity.md]
---

# Vulnerability scan and leak check in the gate

## Why

The gate scanned dependencies with Trivy, which lists every advisory of a module, reachable or
not, and nothing checked that the code left no goroutine behind. The work of the day added
HTTP clients (HIBP), key derivation and JWT claims, so both gaps mattered before anything is
made public.

## What changed

- `task vuln` runs `govulncheck ./...`, which reports only the vulnerabilities the code can
  reach. It is part of `task scan`, so `task check` runs it. It is installed with
  `go install golang.org/x/vuln/cmd/govulncheck@latest` (it was not installed here).
- Its first run found **12 advisories in the Go 1.27.1 standard library** (nine reachable
  through `net/http`, `crypto/tls`, `crypto/x509` and `net/textproto`; fixed in 1.27.2 and
  1.27.3) and two in `golang.org/x/net` 0.61.0 that nothing called. The fix is a toolchain
  bump, not a code change: `mise.toml` now pins Go 1.27.3, and `go.mod` stays on 1.27.1 so a
  consumer is not forced to anything. `golang.org/x/net` is at 0.62.0.
- **The pin needed a second change.** betteralign 0.15.1 was built against an `x/tools` that
  cannot read the export data Go 1.27.3 writes, so `align:check` failed with "export data
  version 5 is greater than maximum supported version 4". betteralign 0.15.4 reads it, and
  `mise.toml` pins that.
- A `goleak` `TestMain` in the root package fails a run that leaves a goroutine behind. The
  asynchronous mail workers (`Config.AsyncMail`) are the only goroutines the module starts
  itself; no package that talks to a database or a cache has it, because their drivers start
  goroutines of their own. A deliberately leaking test was used to confirm it fails.
- Afterwards `govulncheck` reports no reachable vulnerability for `identity` or `identitygin`.
  The one finding left is GO-2026-5932, `x/crypto/openpgp` being unmaintained: it has no fix
  and the module does not import it. Trivy lists it too.

## Impact and migration

Developer tooling only. A contributor needs Go 1.27.3 and betteralign 0.15.4 (`mise install`).
`identitygin`, `ginkit` and the other repos still pin Go 1.27.1 and betteralign 0.15.1; they
need the same two changes together (see the backlog).

## Not included

- `goleak` in packages with database or cache drivers.
- Running `govulncheck` in CI; there is no workflow yet.
