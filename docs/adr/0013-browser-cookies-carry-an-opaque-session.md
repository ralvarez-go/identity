---
adr: 13
status: proposed
date: 2026-12-07
project: identity
---

# Browser cookies carry an opaque session, not a post-quantum token

## Context

[ADR 0012](0012-crypto-agility-and-post-quantum-adoption.md) moves access tokens to ML-DSA and leaves
the cookie transport open. The `gin` adapter puts the access token in an HttpOnly cookie, and
[the prototype](../designs/2026-12-04-ml-dsa-token-prototype.md) measured EdDSA at 598 B, ML-DSA-44 at
3744 B and ML-DSA-65 at 4929 B.

Researched on 2026-12-07:

- A browser ignores a cookie whose name and value exceed 4096 octets, without an error to the server
  ([RFC 6265bis](https://datatracker.ietf.org/doc/html/draft-ietf-httpbis-rfc6265bis), storage model).
- [OWASP](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html) asks for
  a session id that is meaningless to the client, with its meaning held server-side.
- [RFC 10017](https://www.rfc-editor.org/rfc/rfc10017.html) (BCP 212, August 2026) strongly recommends
  a backend-for-frontend, where tokens do not reach the browser, for applications that handle personal
  data. It accepts both session styles inside it. It recommends server-side sessions only at small
  scale, because of session replication; signed client-side sessions are its other option.
- [NIST IR 8547](https://doi.org/10.6028/NIST.IR.8547) (final, October 2026) deprecates EdDSA after
  2030 and disallows it after 2035. It lists ML-DSA-44 as security category 2.
- [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html) defines ML-DSA-44, 65 and 87 for JOSE.
- FN-DSA (FIPS 206) has much smaller signatures, but secondary sources reported no public draft in
  November 2026; NIST's own page was not checked.

The wider research on sessions, tokens and hybrid encryption is in
[the guide](../guides/sessions-tokens-and-hybrid-encryption.md).

No source recommends one answer for post-quantum cookies. A forged signature needs a working quantum
computer at the time of the forgery, so short-lived tokens carry no harvest-now-decrypt-later risk and
the switch is not urgent.

## Options considered

- **ML-DSA-44 JWT in the cookie** — no new code beyond configuration, but about 330 B of room, 3.8 KB
  on every request, a lower category than the ADR 0012 default, and no path to ML-DSA-65.
- **Opaque session id in the cookie, tokens held by the application's backend** — small cookies and
  ML-DSA-65 everywhere else, but needs a session store port in `gin`, a shared store in each
  application, and one lookup per request.
- **Claims sealed into the cookie by the application with a symmetric key** — a common framework
  default (Rails, ASP.NET Core, Auth.js), quantum-resistant and without a session store, but the
  backend no longer holds the access token, which account operations forward to identity as user proof.
- **Opaque access tokens issued by identity** — one format for every client, but every backend must
  introspect or read a shared projection, which couples them to identity on each request.
- **Wait for FN-DSA** — a JWT would fit a cookie, but the standard is not final.

## Decision

Browser cookies carry an opaque session id. The application's backend keeps the access and refresh
tokens server-side and verifies the access token as it does today. Bearer and service-to-service
tokens move to ML-DSA-65.

The deciding reasons: this estate runs at the small scale where server-side sessions fit, three
consumers already have the Valkey wiring for a per-request revocation read, and the cookie stops
depending on the size of any signature.

**Fallback:** if the session store is not in every cookie consumer by the end of 2028, issue ML-DSA-44
and keep the claim set within the cookie limit, so Ed25519 can still be retired before 2030 ends.

## Consequences

- Order: consumers accept both algorithms (safe at any time), then cookie consumers adopt the session
  store, then the issuer switches. One key signs every token, so it cannot switch to ML-DSA-65 while
  any consumer still puts the token in a cookie.
- The session store port and its adapter need a design before code. The change is additive.
- A session store outage signs users out of that application; it must fail closed.
- `gin` should still refuse an oversized access cookie.
- Access tokens stay EdDSA until the switch.
- Revisit if FIPS 206 becomes final, or an application outgrows a single session store.
