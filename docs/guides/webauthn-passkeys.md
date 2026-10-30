---
status: active
project: identity
date: 2026-07-04
related: [designs/2026-07-04-webauthn-extension.md]
---

# WebAuthn / Passkeys — Web Integration Guide

Framework- and language-agnostic. Stack-specific bits are presented as
examples among several options, not the only path.

> See also: [`identity`'s WebAuthn extension
> spec](../designs/2026-07-04-webauthn-extension.md) for a worked
> Go/Postgres example of the backend half of this guide.

## 1. Why WebAuthn, not "raw" biometrics

Browsers and OSes never expose raw fingerprint/face data to a web app —
there is no JavaScript API that talks to Face ID or a fingerprint sensor
directly. The only supported path is the **WebAuthn API**
(`navigator.credentials`), part of the FIDO2 standard:

- The browser asks the OS platform authenticator (Face ID, Touch ID, Windows
  Hello, Android BiometricPrompt) to verify the user locally.
- On success, the OS/device signs a challenge with a private key that never
  leaves the device's secure enclave/TPM.
- The server only ever sees a public key and a signed assertion — never
  biometric data.

So "integrating Face ID / fingerprint" always means **integrating
WebAuthn**, with `authenticatorAttachment: "platform"` to prefer the
device's built-in biometric sensor over external security keys (like a
YubiKey), which WebAuthn also supports natively without extra work.

Practical browser/OS support, including installed PWAs:
- iOS Safari / installed PWA: Face ID / Touch ID via WebAuthn since iOS 16+.
- Android Chrome / installed PWA: fingerprint/face via BiometricPrompt since
  Android 9+ (Chrome 70+).
- Desktop: Touch ID (macOS Safari/Chrome), Windows Hello (Edge/Chrome).

## 2. High-level flow

<!-- diagram: docs/diagrams/webauthn-ceremonies.mmd -->
```mermaid
flowchart LR
    subgraph reg["Registration"]
        r1["BeginWebAuthnRegistration"] --> r2["store the ceremony"] --> r3["FinishWebAuthnRegistrationFor"] --> r4["save the credential<br/>sign count 0"]
    end
    subgraph login["Login with an email"]
        l1["BeginWebAuthnLogin(email)"] --> l2["store the ceremony"] --> l3["FinishWebAuthnLoginFor"] --> l4["verify the assertion,<br/>bump the sign count"] --> l5["issue the token pair"]
    end
    subgraph disc["Discoverable login"]
        d1["BeginDiscoverableWebAuthnLogin"] --> d2["the assertion names the user handle"] --> d3["FinishDiscoverableWebAuthnLogin"] --> d4["user verification,<br/>no second factor"]
    end
    cs["CeremonyStore, or a signed ceremony<br/>(RequireCeremonyStore)"]
    r2 -.-> cs
    l2 -.-> cs
```
<!-- /diagram -->

Two ceremonies, both round-trips through the backend because the browser
cannot generate or verify FIDO2 challenges/signatures itself — only the
authenticator can sign, only the server can verify against the stored public
key.

**Registration** (user already logged in via an existing session, opts into
a passkey/biometric credential):
1. Frontend → backend: request registration options. Backend returns a
   `PublicKeyCredentialCreationOptions` challenge tied to the current user.
2. Frontend: `navigator.credentials.create({ publicKey: options })` →
   triggers the platform authenticator's prompt, returns an attestation.
3. Frontend → backend: send the attestation for verification.
4. Backend verifies it, stores the credential's public key, ID, sign count,
   and transports.

**Login** (no session yet):
1. Frontend → backend: request login options, with an identifier (email) or
   none for a discoverable/passkey-autofill flow. Backend returns a
   `PublicKeyCredentialRequestOptions`.
2. Frontend: `navigator.credentials.get({ publicKey: options })` → triggers
   the biometric/passkey prompt, returns an assertion.
3. Frontend → backend: send the assertion for verification.
4. Backend verifies the signature against the stored public key,
   checks/updates the sign count, and issues a session the same way password
   login does.

From that point on, everything downstream (your auth middleware, your
client-side auth store, your session cookie/token) is unchanged — WebAuthn
only replaces *how* the session credential is obtained, not what happens
after.

## 3. Backend responsibilities

Every backend needs, regardless of language:

1. **A FIDO2 library** that handles attestation/assertion parsing, challenge
   generation, and relying-party (RP) ID/origin validation — do not hand-roll
   this cryptography. Options by ecosystem (not exhaustive, pick one
   actively maintained):
   - Go: `github.com/go-webauthn/webauthn`
   - Node/TypeScript: `@simplewebauthn/server`
   - Python: `py_webauthn` / `webauthn`
   - Java/Kotlin: `webauthn4j`
   - .NET: `Fido2NetLib`
2. **Relying Party config**: an RP ID (bare domain, e.g. `app.example.com`),
   a display name, and the list of allowed origins — must match exactly,
   including scheme, which matters for a PWA that may be opened both as a
   browser tab and as an installed app. `localhost` is treated as a secure
   context by browsers, so RP ID `localhost` works for local dev without
   TLS; anything else needs HTTPS.
3. **Credential storage**, one row per registered authenticator (a user can
   register more than one — phone, laptop, security key — so this is a
   one-to-many table, not columns on the user). Conceptually:
   `credential_id` (opaque, from the authenticator), `user_id`,
   `public_key`, `attestation_type`, `transports`, `sign_count`,
   `created_at`. Exact column types are your DB's concern — see the
   `identity` extension spec linked above for one concrete schema.
4. **Ceremony state storage** for the short window between "options" and
   "verify": the challenge (and a few other fields your library's session
   object carries) must survive that one round trip. It's short-lived
   (~5 minutes) and doesn't need durable storage — an in-memory map keyed by
   a correlation token, a signed cookie, or your existing session/cache
   layer all work. Never trust anything the client echoes back without a
   server-side lookup of the stored ceremony state.
5. **Verify `sign_count` strictly increases on every login.** A
   non-increasing count signals a possibly cloned authenticator — reject and
   force a fallback re-auth (password, or whatever else the account
   supports).

## 4. Frontend responsibilities

`navigator.credentials.create()`/`.get()` are the universal browser APIs —
no library is strictly required, but the raw API returns `ArrayBuffer`
fields that don't serialize to JSON cleanly, so most projects use a thin
wrapper that handles the base64url encoding/decoding:

- Browser: `@simplewebauthn/browser` (pairs with the Node/TS server library,
  but is usable from any frontend framework since it only wraps
  `navigator.credentials`).
- Equivalent thin wrappers exist for other ecosystems; check what your
  backend library's docs recommend pairing it with.

Client-side registration shape:

```ts
import { startRegistration } from '@simplewebauthn/browser'

async function enroll() {
  const options = await api.getRegistrationOptions()
  const attestation = await startRegistration({ optionsJSON: options })
  await api.verifyRegistration(attestation)
}
```

`startRegistration`/`startAuthentication` (or your chosen wrapper's
equivalents) are what trigger the native Face ID / fingerprint / passkey
prompt — there is no custom UI needed or possible for the prompt itself, the
OS renders it.

**Feature detection** — not every device/browser supports platform
authenticators. Always keep a non-WebAuthn fallback (password, magic link,
whatever the app already has) and only show the WebAuthn option when
supported:

```ts
import { browserSupportsWebAuthn, platformAuthenticatorIsAvailable } from '@simplewebauthn/browser'

const supported = browserSupportsWebAuthn() && await platformAuthenticatorIsAvailable()
```

**PWA-specific notes:**
- WebAuthn works identically inside an installed PWA (standalone display
  mode) as in a browser tab, as long as the origin matches the RP's
  configured origins.
- A service worker does not need to intercept or cache anything
  WebAuthn-related — `navigator.credentials` calls bypass the SW's `fetch`
  handler entirely; they're not network requests.
- Conditional UI / passkey autofill (`mediation: "conditional"`) can offer a
  passkey suggestion directly in an email input's autofill dropdown — a
  nice-to-have, not required for a first pass.

## 5. Security notes

- Store `credential_id` and `public_key` as opaque bytes; never log them.
- Keep WebAuthn **additive**: users should always be able to fall back to
  another login method, and losing a device must not lock them out — either
  support multiple credentials per account, or pair WebAuthn with an
  existing recovery path (password, backup codes, email).
- Rate-limit the login-options and login-verify endpoints the same way a
  password login endpoint should be. WebAuthn assertions resist phishing far
  better than passwords, but an options endpoint that echoes back
  user-specific data for unknown identifiers can still leak account
  enumeration — return a shape that looks the same whether or not the
  identifier exists.
- A registered credential is per-device unless the OS/browser syncs it as a
  passkey (iCloud Keychain, Google Password Manager sync passkeys across a
  user's own devices automatically when `residentKey: "required"` and
  platform sync is enabled) — no server-side work is needed either way,
  that's handled by the OS/browser ecosystem.

## 6. Suggested implementation order

1. Backend: credential table, FIDO2 library wiring, the four
   options/verify endpoints (register-options, register-verify,
   login-options, login-verify).
2. Backend: manual verification via `curl`/Postman against the JSON
   options/verify endpoints before touching the frontend.
3. Frontend: feature-detection helper, enrollment UI (usually in account
   settings, since it requires being logged in already).
4. Frontend: the WebAuthn login option on the login screen, wired to
   whatever issues the session on success today.
5. Test matrix: iOS Safari (PWA + tab), Android Chrome (PWA + tab), desktop
   Chrome/Edge (Windows Hello / Touch ID), and the fallback path on an
   unsupported browser.
