---
status: active
project: identity
date: 2026-12-07
related: [adr/0013-split-the-ml-dsa-access-token-over-two-cookies.md, adr/0012-crypto-agility-and-post-quantum-adoption.md, guides/post-quantum-and-ai-cryptography-risk.md]
---

# Sessions, tokens and hybrid encryption

## When to use

When choosing how a browser, a client or a service proves who it is, or where post-quantum hybrid
encryption is needed. Checked on 2026-12-07; recheck the sources before relying on a date or status.
The decision for this estate is [ADR 0013](../adr/0013-split-the-ml-dsa-access-token-over-two-cookies.md),
accepted.

## Sessions or JWT

Use each where it fits:

| Caller | Recommended |
|---|---|
| Browser | A random session id in an `HttpOnly`, `Secure`, `SameSite` cookie; state and timeouts on the server |
| API clients, mobile, service to service | A short-lived signed JWT with a revocation check |

- [OWASP](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html): a session
  id is meaningless to the client, its meaning is stored server-side, and no credential goes in
  `localStorage` or `sessionStorage`.
- [RFC 10017](https://www.rfc-editor.org/rfc/rfc10017.html): strongly recommends a
  backend-for-frontend for applications that handle personal data. Inside one it describes both
  server-side sessions (more control; recommended only at small scale) and signed or encrypted
  client-side sessions.
- A JWT placed in a cookie is not by itself a server-side session: ending it early needs a
  revocation check.

## What frameworks do by default

| Where the session data lives | Framework |
|---|---|
| Server; the cookie holds an id | [Django](https://docs.djangoproject.com/en/stable/topics/http/sessions/) (database), [Laravel](https://raw.githubusercontent.com/laravel/laravel/master/config/session.php) (database) |
| The cookie, protected by a server key | [Rails](https://guides.rubyonrails.org/security.html), [ASP.NET Core](https://learn.microsoft.com/en-us/aspnet/core/security/authentication/cookie), [Auth.js](https://authjs.dev/concepts/session-strategies) without a database |
| The cookie holds a JWT | [Supabase](https://supabase.com/docs/guides/auth/server-side/advanced-guide) server-side rendering |

These are documented defaults, not a survey of what production applications run.

## Post-quantum size in cookies

| Access token | Size | In a 4096 B cookie |
|---|---|---|
| EdDSA | 598 B | fits |
| ML-DSA-44 | 3744 B | fits, about 330 B spare |
| ML-DSA-65 | 4929 B | dropped by the browser; kept when split over two cookies |

Sizes come from [the prototype](../designs/2026-12-04-ml-dsa-token-prototype.md). The browser imposes
the limit per cookie; proxies and servers separately cap the request headers. Splitting the token, a
session id, or claims sealed with a symmetric key avoids the problem.

## Which ML-DSA parameter set

| Parameter set | Security category | Use here |
|---|---|---|
| ML-DSA-44 | 2 | Acceptable (FIPS 204, ADR 0012) for short-lived tokens where size matters |
| ML-DSA-65 | 3 | The default, chosen by ADR 0013 |
| ML-DSA-87 | 5 | CNSA 2.0 requires it for US national security systems; not adopted |

[NIST IR 8547](https://doi.org/10.6028/NIST.IR.8547) lists ML-DSA-44 as category 2, falling to category
1 if the random bit generator has less than 192 bits of security. An ML-DSA-87 token would be about
6.7 KB (estimated from the signature size).

## US national security systems (CNSA 2.0)

For reference; it does not bind these applications.

| Purpose | Algorithm |
|---|---|
| Signatures | ML-DSA-87; LMS or XMSS also allowed for firmware and software signing |
| Key establishment | ML-KEM-1024 |
| Symmetric encryption and hashing | AES-256, SHA-384 or SHA-512 |

The [NSA FAQ](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF) dates, as
reported by search: new acquisitions support it from January 2027, equipment that cannot is phased out
by the end of 2030, and use is mandatory by the end of 2031, with exceptions.

## The warning of December 2026

- On 2026-12-02 the NSA told owners of national security systems to
  [accelerate the move](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/),
  citing undisclosed discoveries by AI companies. Its actions cover signatures, certificates and code
  signing as well as key establishment.
- NSA, CISA and the ONCD assessed no immediate and widespread threat. The UK NCSC kept its dates (2028
  plan, 2031 priority systems, 2035 complete). Germany's BSI said to move high-risk uses early.
- No algorithm was named. That 256-bit curves, Ed25519 among them, are weakened is
  [an inference](https://words.filippo.io/nsa-advisory/), not a statement.

Read through [secondary coverage](https://postquantum.com/security-pqc/nsa-post-quantum-advisory/); the
advisory PDF did not download.

## What is deployed elsewhere

Third-party figures, not vendor statements:

- Hybrid key exchange is on by default in major browsers:
  [about 71% of human traffic to Cloudflare, about 18% of origin servers](https://technologychecker.io/blog/post-quantum-encryption-statistics)
  (October 2026).
- Token signing is mostly classical (RS256, ES256, EdDSA, HS256). Auth0 reportedly
  [announced no post-quantum signing](https://www.cyberkendra.com/quantum-safe/auth0); authentik
  [signs with ML-DSA](https://goauthentik.io/blog/2026-12-04-authentik-version-2026-11/).

## Hybrid encryption

Hybrid means a classical and a post-quantum scheme together, so both must break.

| Use | Hybrid? | Why |
|---|---|---|
| TLS key exchange | Yes, first priority | Recorded traffic can be decrypted later. `X25519MLKEM768` is in [RFC 10024](https://www.ietf.org/ietf-ftp/rfc/rfc10024.pdf) |
| Data stored with `SecretBox` | No | AES-256-GCM is symmetric and stays ([ADR 0012](../adr/0012-crypto-agility-and-post-quantum-adoption.md)) |
| Public-key encryption of backups or files | Yes, where it exists | Same recording risk; outside this module |
| JWT signatures | No (our judgement) | Larger tokens; accepting both algorithms during the switch covers the migration |

A short lifetime protects one token, not the signing key: if the algorithm is broken, new tokens can
be forged from the published key. After the NSA warning of 2026-12-02
([ADR 0013](../adr/0013-split-the-ml-dsa-access-token-over-two-cookies.md)) moving signatures should not wait
for 2030.

## Steps

1. Access tokens in cookies: follow ADR 0013 (ML-DSA-65 over two cookies). Server-side
   sessions remain the option for more control over sessions.
2. TLS: confirm what each public endpoint and each cross-host link negotiates. Go offers
   `X25519MLKEM768` by default; a peer, a proxy or a `CurvePreferences` setting can prevent it.
3. Cross-host links that are cleartext today need TLS before key exchange matters.
4. Inventory public-key encryption outside this module, backups first.

## Not verified

- What any live endpoint negotiates.
- NIST SP 800-63B-4 session wording (seen only in secondary sources, so not cited above).
- The status of composite signatures for JOSE.
- Whether any backup in the estate uses public-key encryption.
