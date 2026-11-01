---
status: draft
project: global
date: 2026-11-01
related: [designs/2026-11-01-identity-events-through-outbox.md, designs/2026-10-31-outbox-and-notifier-libraries.md, adr/0006-transaction-port-for-use-cases.md, adr/0011-outbox-as-built.md]
---

# Identity durable mail through `outbox.Queue`

Replaces the in-memory `asyncQueue` on the mail lane with a durable job queue, so a crash after the commit no longer loses the
verification or reset mail and a down mail provider is retried. Companion to
[identity events through outbox](2026-11-01-identity-events-through-outbox.md) and written the same way: designed, not built, and
gated on a decision (see [Is it worth it](#is-it-worth-it)).

## What exists today

- `Service.deliver(ctx, op, fn)` runs the token-issue-and-send half of a mail flow, inline by default or, with `Config.AsyncMail`,
  in a bounded in-memory pool (`AsyncMailWorkers`, `AsyncMailQueue`, `AsyncMailTimeout`). A full queue drops the job and reports
  `ErrMailQueueFull` to `Config.MailErrorHook`; the caller always gets the same success, so a saturated queue cannot be used to tell
  known addresses from unknown ones. A crash loses what was queued.
- `deliver` wraps password reset, resend verification and the magic-link and email-code sign-in mails. `Register` and the email-change
  request send inline, and the notice to the old address after a change is best effort.
- The message is built by the `EmailComposer` (`VerifyEmail`, `PasswordReset`, `EmailChange`, and the context-aware `...For`
  variants). The context-aware composer reads the **scope** (pool, application) from `ctx` to brand the mail and point the link at
  the right frontend. A deferred job must therefore carry the pool and application, and the handler must rebuild that scope.
- One-time tokens are stored as hashes only. The raw token exists in memory between `IssueOTT` and the send.

## Approach

Add an optional mail queue, off by default: `identity.WithMailQueue(writer MailWriter)`. When set, the flows above stop calling
`deliver` and instead **put a job** and return; the deployment runs a worker that sends.

**The job never holds the rendered message or a token.** It holds what is needed to do the work later:

```go
// MailJob is what the queue stores: the flow, the address, and the scope. The worker issues the token and builds the message.
type MailJob struct {
    Kind          MailKind // verify_email, password_reset, magic_link, email_code, email_change
    Address       string   // canonical address the mail goes to
    UserID        string   // empty when the address has no account (or for flows that look it up)
    PoolID        string
    ApplicationID string
}
```

so the table never holds a live credential (identity stores tokens only as hashes, and a queued rendered mail would undo that).

```
Register:        WithinTx{ users.Create ; Put(verify_email) }
Resend / Reset:  Put(kind)                                   -- no row to be atomic with
Worker (deploy): claim -> Service.HandleMail(job): rebuild scope -> find user by address -> revoke old OTTs -> IssueOTT -> compose -> Mailer.Send
```

**Unknown addresses.** Today's `AsyncMail` enqueues only for known addresses and equalizes timing by running the work off the request
path. With a durable queue the same effect is cheaper and stronger: the flow puts a job **for every address**, known or not, and the
worker finds nothing to do for an unknown one (it ends the job with no mail). The caller's cost is one insert either way. That puts
the address in the job row (personal data, briefly); the per-flow rate limits already bound how many such rows a client can create.

**Failure handling** is `outbox.Worker`'s: a transient error from the composer or the mailer is rescheduled with backoff; a permanent
one (an invalid address, a composer that cannot render) fails the job. Because the worker issues a new token on each attempt after
revoking the previous one, a retry never leaves two live tokens. The default budget (6 attempts, about 15 minutes in total) is shorter
than the mail TTLs, so configure `Retry` to the longest outage worth riding out.

## Components and interfaces

- **Identity (root, no `outbox` import):** `MailKind`, `MailJob`, the port `MailWriter{ Put(ctx, MailJob) error }`, the option
  `WithMailQueue`, the method `Service.HandleMail(ctx, MailJob) error` (the worker body), `Deps.Transactor` (shared with the events
  design), and `ErrMailQueueConfig` when it is combined with `Config.AsyncMail` (one mechanism per flow, rejected at start-up).
- **Adapter package `identity/outboxmail`:** implements `MailWriter` over `outbox.Producer` (encoding `MailJob` as JSON) and
  provides `Handler(*identity.Service) outbox.Handler`, which decodes the payload and calls `HandleMail`. It is the only new place
  that imports `go.ralvarez.dev/outbox`.
- **Deployment (identity-service):** applies `outbox/postgres.Migrations` next to identity's, and runs an
  `outbox.PollDispatcher` with an `outbox.Worker` over `outboxmail.Handler`. Identity never runs a background loop itself.
- **Scope in the job.** `HandleMail` rebuilds the context with `scope.WithPool` and `scope.WithApplication` from the job before it
  calls the composer, and refuses a job whose pool or application is unknown.

## Testing

- Unit, with fakes: each flow puts the right `MailKind`, address and scope; no queue configured keeps today's behaviour; the option
  plus `AsyncMail` is rejected; `HandleMail` ends quietly for an unknown address, sends for a known one, and issues a fresh token per
  attempt.
- On Postgres: `Register` rolls back with no job if the put fails, and creates no job if the user insert fails.
- A test asserts that no stored job payload contains a token, and that a retry leaves exactly one live token.
- `identitytest`: an option that wires `outbox/memory` and a worker that runs jobs synchronously, so a consumer's tests can read the
  mail a flow produced.

## Is it worth it

Be honest about the benefit. **Durability and retries are the point.** The atomicity with the user row ("a rolled-back registration
sends no mail") is small: today `Register` has no later step that could roll back the user, so it only starts to matter once
`Register` also appends an event in the same transaction ([events design](2026-11-01-identity-events-through-outbox.md)).

`identity-service` already gets durable mail by giving `Deps.Mailer` a `notifierclient`: the notifier queues, retries and keeps the
history, with no identity change. So this design earns its cost only for a deployment that embeds identity **without** a notifier
service and cannot lose mail on a crash. If no such deployment exists, leave `asyncQueue` as it is and do not build this.

## Open questions

1. **Is there a deployment that embeds identity without the notifier and needs durable mail?** If not, this stays unbuilt.
2. **Address in the job, or user id only?** The address makes unknown-address handling uniform at the price of personal data in
   `outbox_jobs` until it is pruned; user id only leaves unknown addresses to skip the put and keeps a timing difference.
3. **Which flows in v1?** Suggested: `Register`, resend verification and password reset (the ones `AsyncMail` and `Register` cover);
   the sign-in mails and email change after.
4. **Failed jobs need an operator view.** `outbox.Queue` has no way to list or retry a failed job, only to leave it marked. That is a
   gap in the kit (a `Failed(limit)` and a `Retry(id)`), to be added before this ships, and it is also what the notifier's dead
   letters would need.
5. **Retention.** Jobs hold an address; the Queue's `Prune` age for settled jobs should be short (days, not the Relay's week).

## Risks

- A token written to the table by mistake — the job type has no field for one, and a test checks the stored payload.
- A mail outage now fills the table and retries for minutes — bounded by `Retry` and by the per-flow limits; the worker reports each
  failure through the log and, at the end, a failed job.
- Registration latency gains an insert and a transaction — one short transaction; measure it with the existing Postgres suites.
- Two mail mechanisms to explain (`AsyncMail` and the queue) — rejected together at start-up, and the guide says which to use.
- The scope in the job drifts from the scope of the request — `HandleMail` is tested with a context-aware composer in two pools.
