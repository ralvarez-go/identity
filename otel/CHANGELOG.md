# Changelog

All notable changes to this project are documented in this file. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.3.2] - 2026-12-07

### Changed
- Bump `go.ralva.dev/identity/v3` to `v3.7.0`.

## [0.2.0] - 2026-11-07

### Changed
- **Breaking:** the module path is `go.ralva.dev/identityotel` (was `go.ralvarez.dev/identityotel`); every import changes. The old host keeps serving the earlier tags. Minor bump.

- The backlog is one file per item now: `docs/backlog/project.md` plus one file per item under `pending/`, `active/`, `done/` and `archive/`, with the item id in the filename. `docs-architect` 1.1.0 documents both layouts (this one and the list). Documentation only: no runtime change.

### Added

- `New(Config)` builds an `identity.Observer` over the OpenTelemetry API:
  `identity.login.total`/`identity.login.duration`, `identity.refresh.total`,
  `identity.impersonation.total`, and the `identity.login`/`identity.refresh` spans. Needs an
  identity release with the `Observer` port; until then build it with a `go.work`.
- `identity.password_hash.duration` (algorithm, operation, outcome), from identity's optional
  `PasswordHashObserver`. It records no span: the hasher port has no request context.

## [0.1.0] - 2026-10-31

### Changed
- **Breaking:** the module path is `go.ralvarez.dev/identityotel` (was `github.com/ralvarezdev/identityotel`); every import changes. Minor bump.

