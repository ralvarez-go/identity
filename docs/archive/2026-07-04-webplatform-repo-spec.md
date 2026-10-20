---
status: obsolete
project: identity
date: 2026-07-04
related: [guides/webauthn-passkeys.md, designs/2026-06-19-identity-architecture-spec.md, designs/2026-07-04-webauthn-extension.md]
---

# `webplatform` — Requirements for the New Sibling Repo

> Status: **superseded**. This plan was built as specified (§3, §4) and
> `../webplatform` briefly existed exactly as described below. It was then
> repurposed into [`webpush`](../../../webpush) — a real Go module (`Sender`/
> `SubscriptionStore` ports + VAPID/Postgres adapters), not a docs-only
> knowledge base — once it became clear a reusable *push notification*
> module, by the same "mechanism apps need independently of identity"
> reasoning as `email`, was the actual goal, not a generic multi-topic guides
> collection. The WebAuthn/passkeys guide (§4.1) moved back to
> [2026-07-04-webauthn-passkeys.md](../guides/webauthn-passkeys.md) in this
> repo, since it no longer has a home elsewhere. Kept below as the historical
> record of the original reasoning — the "guides repo" concept itself may be
> worth reviving later if more portable, non-code knowledge accumulates.

---

## 1. What this repo is and why it's separate

Two guides currently sit in `identity/docs/` that don't belong there:

- `biometric-auth-integration-guide.md` — general WebAuthn/passkey web
  integration knowledge (why WebAuthn, ceremony flow, browser/OS support).
- `pwa-os-notifications-guide.md` — PWA + OS-level push notifications
  (service workers, manifest, VAPID, Web Push).

Both were originally distilled from an unrelated project (references to
`wc2026-auth` localStorage keys, SQLite schemas, and `frontend/`/`backend/`
paths that don't exist in this repo — dead giveaways they were pasted in,
not written for `identity`). Neither is an identity/auth **domain** concern:

- WebAuthn *ceremony verification* is identity's concern (see the extension
  spec) but the **generic browser-integration knowledge** — how any web app
  talks to `navigator.credentials`, regardless of backend — is not.
- PWA push notifications have nothing to do with authentication at all; they
  just tend to ship in the same kind of app.

Following this org's own naming rule (`identity`/`email`: bare noun, states
what the thing *is*, no methodology prefix — see
[2026-07-01-spec.md](../designs/2026-06-19-identity-architecture-spec.md) §2), the working name is
**`webplatform`**, not `webguides`. "Guides" names the artifact *format*
(the same trap as a `ddd-` or `hexagonal-` prefix — it says how the content
is written, not what it's about), and format is the one thing likely to
change here: today it's Markdown guides, tomorrow it might gain runnable
examples or a compatibility-matrix table. "Web Platform" is the actual
domain — it's the standards-body term for the collection of browser
APIs/capabilities being documented (WebAuthn, the Push API, Service Workers,
the Web App Manifest). That's stable regardless of how the content is
packaged, same as `identity` stays `identity` whether it's a library or,
per §10 of its own spec, later grows a network transport. Rename freely if a
better name comes to mind — the important part is that it's a sibling repo,
not a folder inside `identity` or `email`.

## 2. Scope

In scope — guides that are useful to *any* web project, not tied to one
app's stack:

1. **WebAuthn / passkey web integration** (generic) — adapted from
   `biometric-auth-integration-guide.md`.
2. **PWA OS-level push notifications** (generic) — adapted from
   `pwa-os-notifications-guide.md`.
3. Future candidates as they come up: OAuth/OIDC frontend flows, CSP/security
   headers, service-worker caching strategies, offline-first patterns —
   anything that's "how do you integrate X into a web app" rather than
   specific to one project's domain model.

Out of scope: anything that only makes sense with a specific domain model
(that stays in the owning repo, e.g. `identity`'s port/adapter shape for
WebAuthn) or that's specific to one running application (that stays in the
app's own repo).

## 3. Repo structure

Mirror the existing `identity`/`email` conventions exactly, since this repo
lives in the same `../` workspace and should feel familiar:

```
webplatform/
├── README.md              // what this repo is, how to use/link a guide, scope rule (§2)
├── CLAUDE.md               // @.rsk/CLAUDE.md, same as identity/email
├── LICENSE
├── docs/                   // guides live here, one file per topic (this doc's own convention)
│   ├── YYYY-MM-DD-webauthn-passkeys.md
│   ├── YYYY-MM-DD-pwa-push-notifications.md
│   └── ...
```

No `go.mod` — this repo is documentation only, not a Go module. If runnable
example snippets are ever added, put them in a `examples/` folder per guide
rather than making the whole repo a buildable package; keep the "just docs"
simplicity unless a concrete need for tested code arises.

## 4. Content requirements — what "generic" means concretely

Both guides need to be rewritten (not just copy-pasted) to strip every
reference to the source project and to make the stack-specific bits
explicitly pluggable:

### 4.1 `webauthn-passkeys.md` (from `biometric-auth-integration-guide.md`)

- Keep: the "why WebAuthn, not raw biometrics" explanation, the
  registration/login ceremony diagram, the browser/OS support matrix
  (iOS Safari, Android Chrome, desktop Touch ID/Windows Hello).
- Remove/genericize: the `github.com/go-webauthn/webauthn` Go-specific
  section should become one example among several — note that equivalent
  libraries exist for other backends (e.g. `SimpleWebAuthn` for Node,
  `webauthn4j` for Java) rather than presenting Go as the only path.
  Frontend-side (`navigator.credentials.create/get`) is already
  language-agnostic — keep as-is, it's genuinely universal browser API.
- Remove entirely: any config struct field names, migration SQL, or table
  names lifted from the old project — those belong in each consuming
  project's own docs (e.g. `identity`'s extension spec), not here.
- Add a short "see also" pointing at `identity`'s
  [2026-07-04-webauthn-extension.md](../designs/2026-07-04-webauthn-extension.md) as a
  worked example of one concrete backend integration, once that's written.

### 4.2 `pwa-push-notifications.md` (from `pwa-os-notifications-guide.md`)

- Keep: the two-phase framing (SSE/foreground toasts vs. true Web Push),
  the client-side pieces list (`manifest.json`, `sw.js` handlers, permission
  request gating on a user gesture), the VAPID explanation, and the "the
  `sub` claim is required, not optional" gotcha — that's a genuinely
  reusable, non-obvious lesson worth keeping verbatim.
- Remove: the `wc2026-auth` reference, the SQLite `push_subscriptions`
  schema (replace with a backend-agnostic description of what fields a
  subscription record needs and why — endpoint, auth key, p256dh key — without
  prescribing a specific DB), and the `backend/internal/service/push.go` /
  `frontend/docs/...` path references.
  - Keep `webpush-go` and `web-push` (npm) as *examples*, not the only
    options, same treatment as the WebAuthn library list.

## 5. What stays behind in `identity`

Nothing needs to be deleted from `identity/docs/` as part of scaffolding
`webplatform` — only after `webplatform` exists and the generic guides are
adapted there should `identity/docs/biometric-auth-integration-guide.md` and
`identity/docs/pwa-os-notifications-guide.md` be removed, at which point:

- The WebAuthn extension spec (this repo,
  [2026-07-04-webauthn-extension.md](../designs/2026-07-04-webauthn-extension.md)) is
  what remains here — it's identity-specific and has no reason to move.
- `pwa-os-notifications-guide.md` has no identity-specific counterpart to
  leave behind; it moves to `webplatform` in full, with no replacement doc
  needed here.

## 6. Suggested sequencing

1. Scaffold `../webplatform` (`README.md`, `CLAUDE.md`, `LICENSE`, `docs/`).
2. Adapt and move `pwa-os-notifications-guide.md` there per §4.2 — no
   dependency on the identity extension work, can happen immediately.
3. Adapt and move `biometric-auth-integration-guide.md` there per §4.1.
4. Once `identity`'s WebAuthn extension (this repo's
   [2026-07-04-webauthn-extension.md](../designs/2026-07-04-webauthn-extension.md)) is
   actually implemented, cross-link both directions and delete the two
   original files from `identity/docs/`.
