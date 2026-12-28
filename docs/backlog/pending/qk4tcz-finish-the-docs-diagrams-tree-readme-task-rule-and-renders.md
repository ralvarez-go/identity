---
title: 'Finish the `docs/diagrams` tree: README, task, rule and renders'
priority: p1
section: diagrams
topics:
    - diagrams
---
Audit 2026-12-27 (`~/Dev/active` diagram coverage): this repo has 21 diagram sources under `docs/diagrams/`, 23 inline Mermaid blocks in the docs, 20 design docs, 14 ADRs. The 2026-12-27 pipeline rollout covered `projects/` only — this
library has **no `docs/diagrams/README.md`, no `docs:diagrams` task, no Diagrams rule
and zero committed renders**.

Work:
- add `docs/diagrams/README.md` listing each diagram;
- add the `docs:diagrams` task (copy from `ralvarez-studio/automation-labs-coding-agents-benchmarks`);
- add the `## Diagrams` rule to `docs/README.md` when the docs tree exists;
- render all 21 sources and commit the `.svg` files.

Done means: the README lists every diagram, every source has a committed render, and
`task docs:diagrams` runs clean.
