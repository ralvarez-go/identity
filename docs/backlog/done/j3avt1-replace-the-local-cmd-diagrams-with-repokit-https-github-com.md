---
title: 'Replace the local `cmd/diagrams` with [repokit](https://github.com/ralvarezdev/repokit) v0.1.0'
priority: p3
section: identity
topics:
    - identity
---

`go.mod` pins it with a `tool` directive, `task diagrams`/`diagrams:check` run `go tool diagrams`, and the copy is gone

change: [adopt repokit diagrams](../../changes/2026-10-30-adopt-repokit-diagrams.md)
