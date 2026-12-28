---
status: active
project: identity
date: 2026-12-04
related: [adr/0012-crypto-agility-and-post-quantum-adoption.md, guides/post-quantum-and-ai-cryptography-risk.md]
---

# Security and post-quantum roadmap

## Scope

The phases that follow the estate security review of 2026-12-03 and ADR 0012. The findings are kept
in this repository (it is private), in
[`docs/reviews/2026-12-03-security-review.md`](../reviews/2026-12-03-security-review.md); the work items are in each
repository's backlog under the topics `security` and `post-quantum`. Item IDs below are backlog IDs.

Out: deprecated repositories, and anything listed as not covered by the review.

## Phases

1. **Contain** — no anonymous caller can reach a control endpoint, and exposed secrets are dead.
   - `plc-platform` (`ncjq5d`) and `openplc` compose: code change made 2026-12-04, uncommitted.
     Still open: gateway issuers and NATS authentication before publishing beyond loopback.
   - `uns-platform` PLC writes and `protocol-mcp`: code change made 2026-12-04, uncommitted. Still
     open: the write secret in the deployment variables, before the next deploy.
   - Secure the public demo and rotate exposed secrets (owner).
   - Track the findings of the public repository privately (owner).
   - Check what is running and exposed on the live hosts (owner).
2. **Fix authorization** — member removal ends sessions, token scopes are enforced, the library's
   five Medium findings and the remaining High findings are closed.
3. **Harden** — Argon2id by default (`s8hs1m`), hybrid TLS verified (`dcpr91`), sealed secrets bound
   to their owner, remaining review items, scanners in CI. Can run beside phase 2.
4. **Make algorithms replaceable** — ADR 0012 accepted; `zm4976`, `dzzktp`, `tmn3yq`, `nmzeng`,
   `fcd2mj`, `45s2j8`, `y28swe`, `2f5bb5`.
5. **Adopt ML-DSA** — `xrr4qa`, `fezmed`, consumers (`b98xa6`, `m2t245`, `dxjhge`, `rah737`), then
   the switch (`g6zhyn`).
6. **Passkeys and upkeep** — `8159p3`, quarterly review of standards and cryptanalysis news, repeat
   the security review starting with what it did not cover.

## Progress 2026-12-04

Identity side of phases 4 and 5, in the identity repository and unreleased: `zm4976`, `dzzktp`, `tmn3yq`,
`nmzeng`, `fcd2mj`, `45s2j8`, `y28swe`, `2f5bb5` and the `xrr4qa` prototype are done. Nothing is switched:
EdDSA stays the default. How to use it is in the
[runbook](../guides/crypto-rotation-and-migration.md). Next: release identity (`sg9a7w`), then the
consumers (`a1nyk5`, `rhh8ys`) before any switch.

## Exit criteria

- [ ] No default or committed credential works on a reachable host
- [ ] All p0 and p1 security items are closed, each with a test where code changed
- [ ] A key can be rotated end to end and the values on an old key can be counted
- [ ] Only ML-DSA access tokens are issued, with a rollback that was tested
