---
title: Decide whether audit is one recorder for every app
priority: p2
section: identity
---
The same audit pipeline exists three times: an internal audit bus in a consumer app (1,394 non-test lines), an internal audit bus in a consumer app (989; `diff` differs in a doc example, the SQL and the tests), and a consumer's identity audit packages (two copies of one shape, see a consumer backlog item). All three map `identityauth.AuditEvent` to `ralvarezdev.app.audit.v1` and hand the encoded event to `outbox`.

Both app items record "stays until next touched" (consumer backlog items), which is a deferral, not a decision about where it belongs. The estate rule says a module lives with the thing it is a surface of: the event is identity's, the relay is `lib/outbox`'s, and only the table is the app's.

Options:
1. `identity/audit`: `Recorder` (event to contract, detail allow-list), a `Store` port, the outbox relay wiring; apps keep their sqlc and store. Reopens g7a2bn in the other direction.
2. Keep it app-side and make the two app copies one module in `lib` (`outbox/audit`) without the identity event type.
3. Keep the deferral and record it in the identity design with the measured sizes, so it is not rediscovered a third time.

Exit: one option recorded, and the two consumer items point at it. Related: wm3ytk and the consumer backlog items.

### Decided 2026-11-21
Option 3, with option 1 as the target shape: defer until a consumer backlog item unifies
`identity/{audit,appaudit}`, then extract `identity/audit` with an app-supplied `Mapper` so the
framework does not import `contracts`. The reasoning, the measured sizes and the rank-rule conflict
are in [audit ownership](../../designs/2026-11-21-audit-ownership.md). The extraction is `9a4xvj`;
the consumer apps stay blocked on it rather than on their own deferral.
