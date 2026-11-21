---
title: 'identity/audit: one recorder with a mapper seam'
priority: p3
section: identity
---
The recorder every app copies: `Recorder` (`identityauth.AuditEvent` to an app-supplied `Mapper`),
the `Store` port, the outbox relay wiring, the NATS sink and the metrics. It takes the encoded
`id`/`payload` from the mapper, so the framework does not import `contracts`.

Apps keep their mapper (with the detail allow-list) and their sqlc store; `ralvafi` and `ralvagym`
then delete `internal/auditbus` and keep only those two pieces.

Blocked by `ralvapass#g7a2bn` (audit and appaudit on one bus core): extract once, from the merged
shape. Design: [audit ownership](../designs/2026-11-21-audit-ownership.md).
Exit: the module is published, both app items migrate in one wave, and `lib/outbox` is unchanged.
