---
title: 'Follow-ups of the two new modules, none blocking'
priority: p3
section: identity
topics:
    - notifier
---

`outbox`: a generic `natsjs` sink (the notifier's is tied to its subjects and protobuf), a Prometheus hook for `RelayPass`, a configurable table name if a second consumer wants one, an `outboxtest` package if `memory` stops being enough. `notifier`: split the console, sender book and domain checks into sub-packages (design 4.2 item 4), enable `betteralign` (22 structs in the moved code would be reordered, one with a positional literal), run the doc-comment check, and decide whether `Enqueue` joins the ambient transaction (`Deps.Transactor`, design 4.2 item 1; not built)

design: [outbox and notifier as libraries](../../designs/2026-10-31-outbox-and-notifier-libraries.md)
