---
adr: 13
status: accepted
date: 2026-12-07
project: identity
---

# Split the ML-DSA-65 access token over two cookies

## Context

[ADR 0012](0012-crypto-agility-and-post-quantum-adoption.md) moves access tokens to ML-DSA and leaves
the cookie transport open. The `gin` adapter puts the access token in an HttpOnly cookie, and
[the prototype](../designs/2026-12-04-ml-dsa-token-prototype.md) measured EdDSA at 598 B, ML-DSA-44 at
3744 B and ML-DSA-65 at 4929 B.

Researched on 2026-12-07, in more detail in
[the guide](../guides/sessions-tokens-and-hybrid-encryption.md):

- A browser ignores a cookie whose name and value exceed 4096 octets, without an error to the server
  ([RFC 6265bis](https://datatracker.ietf.org/doc/html/draft-ietf-httpbis-rfc6265bis), storage model).
  The limit is per cookie; proxies and servers separately cap the request headers.
- Tested in headless Chromium 159 against `localhost`, with filler values: 4929 B in one cookie was
  dropped, the same size over two cookies was kept, and so was a cookie of exactly 4096 B.
- No source recommends one answer for post-quantum cookies.
  [OWASP](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html) and
  [RFC 10017](https://www.rfc-editor.org/rfc/rfc10017.html) describe server-side sessions, and RFC
  10017 also accepts signed client-side ones.
- [NIST IR 8547](https://doi.org/10.6028/NIST.IR.8547) deprecates EdDSA after 2030 and disallows it
  after 2035.
- On 2026-12-02 the NSA told owners of national security systems to accelerate the move to
  post-quantum cryptography, citing undisclosed discoveries, while NSA, CISA and the ONCD assessed no
  immediate and widespread threat
  ([coverage](https://postquantum.com/security-pqc/nsa-post-quantum-advisory/)). No algorithm was
  named. [One expert reading](https://words.filippo.io/nsa-advisory/) is that 256-bit curves, Ed25519
  among them, are weakened without a quantum computer. If so, tokens could be forged from the
  published key and a short lifetime would not help.

## Options considered

- **ML-DSA-65 split over two cookies** — keeps the ADR 0012 default with no session store, and ASP.NET
  Core and Auth.js split large cookies this way. It costs about 5 KB on every request, and `gin` must
  split, join and clear the parts.
- **ML-DSA-44 in one cookie** — no cookie code, but about 330 B of room and a lower security category.
- **ML-DSA-87, the CNSA 2.0 choice** — the largest margin, required for US national security systems,
  which these applications are not. A token would be about 6.7 KB (estimated), close to a common 8 KB
  header limit.
- **Opaque session id, tokens held by the application's backend** — small cookies and server-side
  control, but a session store port, a shared store in each application and one lookup per request.
- **Claims sealed into the cookie with a symmetric key** — quantum-resistant and no store, but the
  backend no longer holds the access token, which account operations forward to identity as user proof.
- **Opaque access tokens issued by identity** — couples every backend to identity on each request.

## Decision

Sign access tokens with **ML-DSA-65**, and let `gin` split an access cookie that does not fit over two
cookies. Do not wait for 2030.

- The first part keeps the current cookie name and the second takes the name plus `.1`, so a token
  that fits is written as it is today.
- Writing a one-part token and clearing the session both expire the second cookie.
- A token that does not fit two cookies is an error, never a silent write.
- A missing or stale part fails signature verification.

The deciding reasons: it gives the stronger default already chosen, without new infrastructure. The
uncertainty raised in December is about whole algorithm families, which a larger parameter set does
little against; being able to replace the algorithm is the protection, and ADR 0012 provides it.

## Consequences

- Order: upgrade `gin` in every cookie application, make every verifier accept ML-DSA-65, switch the
  issuer, wait out token lifetimes, remove Ed25519 from the allow-lists and the JWKS.
- **Forgery of Ed25519 tokens stays possible until Ed25519 is removed**, not when the issuer switches.
- Application code that reads the access cookie itself must use the `gin` helper.
- Every proxy in front of an application must accept the larger request; check before switching.
- Firefox and Safari are not tested.
- A server-side session stays open as a later change, for control over sessions rather than for size.
- Revisit if an ML-DSA weakness is published, FIPS 206 becomes final, or a proxy cannot take the size.
