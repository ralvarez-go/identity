---
status: done
project: identity
date: 2026-10-28
related: [changes/2026-10-28-email-normalization.md, changes/2026-10-28-email-boundaries.md, backlog/identity.md]
---

# The canonical email form lives in the email kit

## Why

Identity stored one form of the address and the `email` kit owned the address value object
(`Address`/`NewAddress`) that every consumer, notifier-service included, uses to send. That left two
copies of the same rule: `user.normalizeEmail` folded case, whitespace and NFC, and the kit kept the raw
spelling, so a recipient supplied by an operator could reach the mailer in a form identity would never
store. There is a real second consumer — notifier sends to addresses it did not create — so the rule
belongs in the kit.

## What changed

- `email` v0.5.0: `CanonicalAddress(raw)` returns the form to store and compare — trimmed, NFC, domain
  in ASCII (IDN becomes punycode) and lower-cased — and refuses a display name, a comment or a quoted
  local part with the new `ErrNotBareAddress`, leaving `NewAddress` as the delivery-form parser.
  `Address.Addr()` exposes the bare address that `String()` hides behind `<>`.
- `user.NewEmail` still applies identity's stricter rule (bare address, ASCII local part, dotted domain
  with a 2+ letter suffix) but takes the canonical string from the kit; `normalizeEmail` and the
  `x/text` import are gone from identity.
- A consequence worth stating: an internationalized **domain** is now accepted and stored as its
  punycode form (`ana@bücher.de` becomes `ana@xn--bcher-kva.de`), while a non-ASCII local part is still
  refused. A display name, a comment or a quoted local part is refused with `ErrInvalidEmail`, as
  before.

## Not included

- The other modules that depend on `email` (`identitygin`, `identityclient`, `identityotel`,
  `notifierclient`) stay on v0.4.1 until they next change; only identity needed the new API.
- Provider-specific rewriting (Gmail dots, `+tags`) is still not done, in either place.
