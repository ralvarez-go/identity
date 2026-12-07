---
status: active
project: identity
date: 2026-12-04
related: [adr/0012-crypto-agility-and-post-quantum-adoption.md, plans/2026-12-04-security-and-post-quantum-roadmap.md]
---

# ML-DSA access tokens: prototype and measurements

## Approach

`golang-jwt` v5.3.1 has no ML-DSA method. `auth/jwt` adds a thin signing method over the standard library's
`crypto/mldsa` (FIPS 204), so no dependency is added and no primitive is implemented here
([ADR 0012](../adr/0012-crypto-agility-and-post-quantum-adoption.md)). The JOSE encoding is RFC 9964:

- `alg` is `ML-DSA-44` or `ML-DSA-65`; the signature context string is empty.
- The JWK has `kty` `AKP`, a required `alg` and `pub`. The `kid` is the RFC 7638 thumbprint over
  `alg`, `kty`, `pub`.
- Private keys are PKCS#8 PEM holding the 32-byte seed. ML-DSA-87 is not in the vetted list.

The method is registered in `golang-jwt`'s global registry, which is how its parser resolves a header.

## Interoperability

| Check | Result |
|---|---|
| RFC 9964 appendix A.1, ML-DSA-44 and 65: JWS verifies, `kid` matches the thumbprint, seed gives `pub` | in `TestMLDSAAgainstRFC9964` |
| OpenSSL 3.5.9 verifies signatures issued here, both parameter sets | checked by hand, 2026-12-04 |
| `jwt.ParseSignerPEM` reads an OpenSSL seed-only key | checked by hand, 2026-12-04 |
| `jwt.ParseSignerPEM` reads OpenSSL's default key format (seed and expanded key) | **no**: Go refuses it; convert with `-provparam ml-dsa.output_formats=seed-only` |

## Sizes

A user token with `iss`, `aud`, `client_id`, `uid`, `auth_time` and a 16-character application code
(`TestTokenSizes`).

| Algorithm | Token | Signature (base64url) | JWKS with one key |
|---|---|---|---|
| EdDSA | 598 B | 86 B | 168 B |
| ML-DSA-44 | 3744 B | 3227 B | 1865 B |
| ML-DSA-65 | 4929 B | 4412 B | 2718 B |

## Cost

`go test ./auth/jwt -run xxx -bench . -benchmem`, Go 1.27.4, i7-13620H, one run. Per token, claims included.

| Algorithm | Issue | Validate |
|---|---|---|
| EdDSA | 22 µs | 37 µs |
| ML-DSA-44 | 275 µs | 81 µs |
| ML-DSA-65 | 416 µs | 125 µs |

## Parameter set

**ML-DSA-65 is the one to choose**, as ADR 0012 decided: well under a millisecond to sign and validate.
**It does not fit a cookie** (browsers cap one at 4096 bytes), so it suits `Authorization` header
transports only. A deployment that carries the access token in a cookie must use ML-DSA-44, keeping the
application code and other claims small (about 350 bytes of room), or opaque session tokens.

No algorithm is switched by this work: the default stays EdDSA.

Later: [ADR 0013](../adr/0013-split-the-ml-dsa-access-token-over-two-cookies.md) splits an ML-DSA-65 token
over two cookies, which replaces the ML-DSA-44 or opaque session advice above.

## Risks

- A cookie transport given ML-DSA-65 loses the cookie in the browser without a server error — the table
  above; check the transport before selecting it.
- Proxies and servers cap request headers (often 8 KB in total) — measure with real cookies before switching.
- `crypto/mldsa` returns errors under the Go FIPS 140-3 module v1.0.0 — do not select ML-DSA in such a build.
- A later `golang-jwt` release may register the same names — its method would meet keys of another type
  and refuse them; replace the local method then.
- Hardware and managed key stores for ML-DSA were not evaluated.
