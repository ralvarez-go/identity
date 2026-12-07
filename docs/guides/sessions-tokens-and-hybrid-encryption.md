---
status: active
project: identity
date: 2026-12-07
related: [adr/0013-browser-cookies-carry-an-opaque-session.md, adr/0012-crypto-agility-and-post-quantum-adoption.md, guides/post-quantum-and-ai-cryptography-risk.md]
---

# Sessions, tokens and hybrid encryption

## When to use

When choosing how a browser, a client or a service proves who it is, or where post-quantum hybrid
encryption is needed. Checked on 2026-12-07; recheck the sources before relying on a date or status.
The decision for this estate is [ADR 0013](../adr/0013-browser-cookies-carry-an-opaque-session.md),
proposed.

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
| ML-DSA-65 | 4929 B | dropped by the browser |

Sizes come from [the prototype](../designs/2026-12-04-ml-dsa-token-prototype.md). A session id, or
claims sealed with a symmetric key, avoids the problem.

## Hybrid encryption

Hybrid means a classical and a post-quantum scheme together, so both must break.

| Use | Hybrid? | Why |
|---|---|---|
| TLS key exchange | Yes, first priority | Recorded traffic can be decrypted later. `X25519MLKEM768` is in [RFC 10024](https://www.ietf.org/ietf-ftp/rfc/rfc10024.pdf) |
| Data stored with `SecretBox` | No | AES-256-GCM is symmetric and stays ([ADR 0012](../adr/0012-crypto-agility-and-post-quantum-adoption.md)) |
| Public-key encryption of backups or files | Yes, where it exists | Same recording risk; outside this module |
| JWT signatures | No (our judgement) | Larger tokens; accepting both algorithms during the switch covers the migration |

A signature on a short-lived token cannot be attacked after the token expires, so moving signatures
is less urgent than moving key exchange.

## Steps

1. Browser sign-in: follow ADR 0013 once accepted.
2. TLS: confirm what each public endpoint and each cross-host link negotiates. Go offers
   `X25519MLKEM768` by default; a peer, a proxy or a `CurvePreferences` setting can prevent it.
3. Cross-host links that are cleartext today need TLS before key exchange matters.
4. Inventory public-key encryption outside this module, backups first.

## Not verified

- What any live endpoint negotiates.
- NIST SP 800-63B-4 session wording (seen only in secondary sources, so not cited above).
- The status of composite signatures for JOSE.
- Whether any backup in the estate uses public-key encryption.
