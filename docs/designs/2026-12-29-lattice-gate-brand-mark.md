---
status: active
project: identity
date: 2026-12-29
related: []
---

# Brand mark: `lattice-gate` and the discarded concepts

## Approach

Three distinct concepts were drawn, each isolating a different pillar of the brief — posture and
gating, architecture, and package identity — so the choice was between different metaphors rather
than variations of one shape. The adopted kit lives at `site/public/logo/lattice-gate/`, rendered on
the site by `site/src/components/BrandMark.tsx`.

## `lattice-gate` (chosen)

- **Intention:** capture the "instrument, not fortress" posture, the strict architecture gate, and
  post-quantum crypto agility.
- **How it maps:** four corner brackets act like an optical reticle or compiler boundary — the gate
  whose exceptions can only shrink — framing a bounded context without closing it off like a wall or
  a shield. The rotated diamond inside is a restrained nod to post-quantum lattice cryptography and
  a verified identity core, avoiding padlocks and keys entirely.
- **Why it won:** the strongest, cleanest silhouette at 16px; communicates precision engineering
  immediately. Trade-off: corner-bracket reticles are a familiar developer-tool motif, so the mark
  leans on mood and restraint rather than literally diagramming the codebase.

## `inward-hex` (discarded)

- **Intention:** translate hexagonal architecture and dependency inversion as literally as possible.
- **How it maps:** an outer perimeter split into three discrete segments (adapters and self-contained
  vertical slices) with three inward-pointing ticks forcing dependencies toward the solid hexagonal
  core (the pure domain).
- **Why it lost:** the most literal match, but more visual noise at 16px — more strokes, more gaps,
  thinner line weights — and closer to a technical diagram (or generic node/network icon) than a
  tight, iconic mark.

## `slice-i` (discarded)

- **Intention:** anchor the mark to the Go package name (`identity`) and vertical-slice structure
  with a typographic monogram.
- **How it maps:** a solid vertical bar represents a single self-contained slice or bounded context,
  topped by a hexagonal tittle for the domain core and flanked by subtle boundary ticks for
  additive-only discipline, paired with a monospace wordmark for the importable Go library angle.
- **Why it lost:** a lowercase `i` is hard to make distinctive — at small sizes it drifts toward a
  generic "info" icon — and the low-opacity flanking lines disappear or muddy at 16px.

In short, `inward-hex` explained the wiring, `slice-i` explained the packaging, and `lattice-gate`
captured the discipline — which is why it holds up best across scales.

## Risks

- Low: the reticle motif is common in developer tools, so the mark relies on typography and the
  Zinc + Indigo palette for distinctiveness.
