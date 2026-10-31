# Contributing

identity is maintained by a single maintainer. Changes are welcome, but they are reviewed
slowly, and a pull request may wait a while before it is looked at.

## Before you change code

- Read `AGENTS.md` for the layout, the commands and the house rules: additive changes only
  within a major version, schema changes as forward-only migrations, and no import from an
  adapter into a domain package.
- Read the architecture decisions in `docs/adr/` before a structural change. An accepted ADR is
  never edited; a change of decision gets a new ADR.

## Running the checks

```sh
task check        # the quality gate: format, lint, vet, staticcheck, vulnerability scan
go test -p 1 ./...
```

The integration tests start Postgres containers. Run them with `-p 1`; under load a container can
miss its readiness deadline, and a second run of the package in isolation passes.

## Commits and pull requests

- Conventional Commits, with an imperative subject line.
- One logical change per commit. A change that alters the public API says so in the CHANGELOG
  under `Unreleased`.
- A change to documentation, the backlog or the CHANGELOG goes in the same commit as the code it
  describes.

## Licence of contributions

By contributing you agree that your contribution is licensed under the same terms as the project.
