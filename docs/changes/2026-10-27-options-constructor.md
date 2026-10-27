---
status: done
project: identity
date: 2026-10-27
related: [plans/2026-10-26-better-auth-adoption.md, backlog/identity.md]
---

# The options constructor: New takes Deps and options

## Why

`identity.New` took eighteen positional arguments: the user service, seven auth
stores, the cache, pre-auth, issuer, hasher, limiter, TOTP, credentials,
WebAuthn, mailer and config. Every wiring change was an edit at the same
positional call, and there was no seam for the hooks work (A3a), which
registers before/after hooks as options. `identity.Deps` already named every
port, so the two constructors can be one.

## Impact and migration

Breaking for consumers that called `New` with positional arguments; callers of
`NewFromDeps` keep working with a deprecation notice.

1. Replace the positional call with `identity.New(identity.Deps{...})`.
2. Check the returned error: `New` now reports nil dependencies
   (`ErrMissingDependency`), an invalid `Config.EmailComposer` and an invalid
   `auth.Config` at startup, as `NewFromDeps` did.
3. Move configuration tweaks into `identity.With(func(c *identity.Config){...})`,
   or set them on `Deps.Config` before the call.
4. `NewFromDeps(deps)` remains as the deprecated one-argument form.

In this module the positional constructor was called from `deps.go` and from
`identitytest`; both now go through `New(deps)`, and the quick start in
`README.md` was updated.

## What changed

- `New(deps Deps, opts ...Option) (*Service, error)` replaces the eighteen
  positional arguments and applies the options to the configuration before the
  ports are wired.
- `Option` is `func(*Config)`; `With(fn)` is the generic option constructor for
  settings that have no dedicated option yet. Nil options are ignored, and an
  option never mutates the caller's `Deps`.
- `NewFromDeps(deps)` is deprecated in favor of `New`.
- The wiring lives in the unexported `newService(deps)`.

## Not included

Hooks. A3a adds them over the same option mechanism (`WithHooks` or equivalent).
Options change the configuration before wiring; an option that must wrap a port
rather than set a value needs a different seam and is out of scope here.
