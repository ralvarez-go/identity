---
title: 'Follow-ups of the two new modules, none blocking'
priority: p3
section: identity
topics:
    - notifier
---

`outbox`: a generic `natsjs` sink (the notifier's is tied to its subjects and protobuf), a Prometheus hook for `RelayPass`, a configurable table name if a second consumer wants one, an `outboxtest` package if `memory` stops being enough. `notifier`: split the console, sender book and domain checks into sub-packages (design 4.2 item 4), enable `betteralign` (22 structs in the moved code would be reordered, one with a positional literal), run the doc-comment check, and decide whether `Enqueue` joins the ambient transaction (`Deps.Transactor`, design 4.2 item 1; not built)

**Done 2026-11-03:**
- `notifier`: `betteralign` is clean (notifier service `ec74c9c`). It was 13 structs, not 22, and one was blocked by a positional
  composite literal in `notifier/console_applications.go`, keyed first. Two passes were needed: the first reorder frees the
  alignment the next one wants.

**Still open, with the reason:**
- `outbox`, **Prometheus hook**: `RelayConfig.OnPass` already receives a `RelayPass` with backlog, published, failed and parked,
  so what is missing is a metrics adapter (a `prometheus` sub-package or an example), not a hook. Do it when a dashboard wants
  the numbers.
- `outbox`, **configurable table name** and **`outboxtest`**: both are "if a second consumer wants one"; the table name is in
  every SQL constant plus the migrations, so it is a real change for no current caller.
- `outbox`, **generic `natsjs` sink**: the notifier's is tied to its subjects and protobuf; generalising it needs a second
  consumer to design against.
- `notifier`, **sub-package split** and **`Enqueue` in the ambient transaction**: design decisions (4.2 items 4 and 1), not
  cleanups.
- `notifier`, **doc-comment check**: the repo has no doccheck config yet; adding one is a separate change (the identity repo's
  `.golangci.doccheck.yml` is the template) and it will surface the comments of the moved code.

design: [outbox and notifier as libraries](../../designs/2026-10-31-outbox-and-notifier-libraries.md)
