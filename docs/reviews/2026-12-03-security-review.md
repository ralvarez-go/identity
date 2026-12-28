# Security review: auth, authorization, signing and cryptography

Date: 2026-12-03. Scope: `~/Dev/active`. Kept in the private identity repository because it lists
open vulnerabilities.

**Method:** read-only source review in four parallel passes, plus `govulncheck` and, for the
non-identity projects, `gitleaks` on history. Nothing was exploited or probed live.
"Verified" below means the main reviewer re-read the code for that finding; the rest come from a
single pass. PLAUSIBLE marks anything depending on unread code or deployment state.

`automation-labs-go-pkg` and `desaparecidos-venezuela` are deprecated: their findings below are kept
for the record and have no backlog items.

## Summary

| Area | Critical | High | Worst problem |
|---|---|---|---|
| identity library | 0 | 0 | Five Medium gaps |
| ralvapass | 0 | 1 | Removing a member does not end their sessions |
| Identity consumer apps | 0 | 1 | ralvafi ignores token scopes |
| Industrial, robotics, infra | 3 | 4 | Unauthenticated control paths to PLCs and the host |

## Patterns across projects

1. **Fail-open defaults:** an empty token or secret disables the check (uns), fallback API keys
   (plc-platform, openplc), MCP servers open without a key.
2. **Control endpoints published on all interfaces** with weak or no auth.
3. **Token scopes are not enforced** by ralvafi, ralvagym or repuestos.
4. **Revocation and membership changes do not propagate:** ralvapass, repuestos, and PATs in the
   library.
5. **Encryption without context binding:** `SecretBox` seals with nil AAD.

## Fix order

1. plc-platform and openplc compose: bind to 127.0.0.1, remove the fallback key, require issuers
   and NATS auth.
2. uns: make write validation fail closed, set the write secret in ansible, authenticate
   `protocol-mcp` and turn direct write off.
3. uns public demo: change the Grafana password, require Access, protect FalkorDB, rotate
   committed secrets.
4. ralvapass membership revocation; ralvafi token scopes and session-only admin routes.
5. vtitan backend and auto-annotator auth; uns assignment tenant overwrite.
6. Library Mediums, then the remaining items.

## Critical (verified)

| # | Where | Issue | Fix |
|---|---|---|---|
| C1 | `automation-labs-plc-platform/ops/compose/docker-compose.yml:156,159,196,239,283` | APIs published on all interfaces with a public fallback `CORE_API_KEY` and `docker.sock` mounted; MCP gateways hold the key and the base file sets no issuers, so `/mcp` is open. NATS client port published without auth. A LAN or VPN peer can drive runtimes and likely reach the host. Live VM overlay: PLAUSIBLE. | `${CORE_API_KEY:?}`, loopback bind, issuers file and nats-auth overlay mandatory |
| C2 | `uns-platform/workerruntime/types.go:133` | `ValidateWrite` accepts an empty token even when a secret is set; ansible enables writes and never sets `WORKER_WRITE_JWT_SECRET`. Anyone who can publish the write subject can write to a PLC. | Reject empty token; refuse to start with writes on and no secret |
| C3 | `uns-platform/cmd/protocolmcp/main.go:46,75`, `deploy/docker-compose.yml:757` | Unauthenticated MCP, direct write on, caller chooses the Modbus host, port published (compose deployment). | Bearer auth, loopback, direct write off |

## High

| # | Where | Issue | Fix |
|---|---|---|---|
| H1 (verified) | `ralvapass/internal/bootstrap/stack.go:242`, `userauth.go:129`, `identity/consoleapps.go:192-215` | No entry gate or credential revoker wired; suspend or remove of a member never revokes, so sessions and PATs keep working | Wire `Deps.Entry` and the revoker; revoke in console paths |
| H2 (verified) | `ralvafi/internal/api/middleware/authz.go:29,60`, `router/routes.go` | `claims.Scopes` is never read; admin routes accept PATs. A leaked narrow token of an admin can manage users | Intersect with scopes; require a session on admin, session and token routes |
| H3 | `uns-platform` public demo: `deploy/ansible/roles/observability/defaults/main.yml:26`, `terraform/digitalocean-defense/variables.tf:177`, `ansible/roles/postgres/tasks/main.yml:146,151` | Vendor-default Grafana admin password on a public hostname; empty Access allow-list leaves the FalkorDB browser public; committed `AUTH_SECRET` and `ENCRYPTION_KEY` | Vault secrets, mandatory Access, FalkorDB password |
| H4 | `teamvoltimor/vtitan/other/apps/backend` (`internal/api/robot/handlers.go:29`, `internal/http/constants.go:31`, `internal/edge/ws.go:30`) | No auth on HTTP and gRPC robot control; CORS `*`; WebSocket origin check off. A website opened on the LAN can command the robot | Token auth, origin allow-list, loopback default |
| H5 | `uns-platform/controlplane/assignment/postgres/sql/assignment_upsert.sql:4` | `ON CONFLICT (id)` overwrites `tenant`: cross-tenant takeover of an assignment | Key on `(tenant, id)` |
| H6 | `teamvoltimor/vtitan/other/apps/auto-annotator/api/domain/annotation/service.go:92-120` | No auth, published on :80; unsanitized class name used as a directory: path traversal write | Validate names, add auth |

## identity library

No Critical or High. `govulncheck` clean in all three modules. Medium items 1 to 5 verified.

| # | Sev | Where | Issue | Fix |
|---|---|---|---|---|
| L1 | Medium | `pat.go:250-304` | `AuthenticatePAT` skips the application entry gate: a user never admitted to an invite-only app can pass with a pool-scoped token (needs that pool configuration) | Call `CanEnter` when an application is on the context |
| L2 | Medium | `account.go:172-194`, `recovery.go:85-91` | Email-change token is not bound to an address; password reset leaves the pending change and its token alive | Bind the address to the token; revoke on reset and change |
| L3 | Medium | `webauthn.go:14`, `totp.go:17-78`, `gin/passkeys.go:136-181` | Passkey and TOTP enrolment need no fresh authentication: a stolen session can persist | Claims-taking `Fresh` variants, used by gin routes |
| L4 | Medium | `auth/service_webauthn.go:275-303`, `auth/webauthn/adapter.go:178` | Email-first passkey login issues tokens without TOTP, and user verification is not required by default | Force verification, or require TOTP when it is absent |
| L5 | Medium | `servicetokens.go:133-215` | A suspended pool's service accounts still mint and authenticate | Check pool state in both paths |
| L6 | Low | `account.go:33-52` | `ChangePassword` is unthrottled | Attempt limiter |
| L7 | Low | `auth/jwt/jwksclient.go:97-138` | A cancelled caller aborts the JWKS refresh and blocks retry for 30 s | Detached context, singleflight |
| L8 | Low | `oauth.go:420`, `flowlimit.go:127` | OAuth callback limit is one bucket per provider and pool: easy lockout | Key by client IP |
| L9 | Low | `auth/ceremony.go:157-186` | Stateless signed ceremony omits pool and application | MAC them, or require a store |
| L10 | Low | `auth/totp/secretbox.go:74,95` | Nil AAD: a database writer can move sealed secrets between users | AAD of purpose, pool and user, versioned |

Checked and sound: JWT algorithm pinning, audience and expiry; atomic refresh rotation with reuse
detection; OAuth state, PKCE and nonce; TOTP replay guard when configured; single-use backup codes;
Argon2id bounds; constant-time comparisons; RLS forced on pool tables.

## ralvapass

An identity service, not an end-to-end encrypted vault: the server sees passwords, TOTP secrets and
tokens in transit. Ed25519 access tokens (15 min), 30-day refresh tokens stored as digests, TOTP
secrets under AES-256-GCM, bcrypt cost 10 by default.

| Sev | Where | Issue | Fix |
|---|---|---|---|
| Medium (High with shared pools) | `identity/rpc/ownership.go:35`, `identityv3/accounts.go:41`, `rpc/account.go` | Any app backend can act on any pool user, with a fabricated fresh `AuthTime`: account takeover from one compromised backend | Require user proof and caller-app membership |
| Medium | `identity/admin/rest/adminapi_operator.go:80`, `adminapi_signin.go:235` | A session from before TOTP enrolment becomes fully privileged | Revoke other sessions on enable |
| Medium | `identity/identityv3/accounts.go:65` | Unthrottled password check behind disable-TOTP and delete | Use the throttled check |
| Medium (deployment) | `internal/bootstrap/bootstrap.go:79-93`, `docker-compose.yml:48` | No TLS; Valkey without password | TLS or isolated networks; `requirepass` |
| Low | `authflows/handlers.go:121,144` | Wrong refresh cookie name with a prefix; logout errors swallowed | Use the cookie method; return the error |
| Low | `authflows/rest.go` | No origin guard on routes (PLAUSIBLE login CSRF) | Mount `RequireSameOrigin` |
| Low | `identity/adminauth/failures.go:57` | Failure delay is not a throttle | Return 429 |
| Low | `internal/bootstrap/userauth.go:98` | Starts in production without TOTP key or pepper | Fail closed |
| Low | `client/connectrpc/signin.go` | Revocation check optional and fail-open | Fail closed by option, documented |

Also: `docker-compose.yml:128` names `identity-valkey`; the service is `ralvapass-valkey`.
Consider moving the default hasher to Argon2id. `ralvapass.rename` is a stale worktree.

## Other identity consumers

`govulncheck` clean on 20 modules.

| Sev | App | Where | Issue |
|---|---|---|---|
| Medium | repuestos | `internal/api/middleware/auth.go:96-115` | Token scopes ignored |
| Medium | repuestos | `internal/apiserver/apiserver.go:483` | No revocation check: revoked tokens live until expiry |
| Medium | repuestos | `internal/apiserver/apiserver.go:182` | All proxies trusted: spoofable client IP |
| Medium | ralvagym | `gym/rest/router.go:130`, `gym/grpc/server.go:130`, `internal/gymserver/mcp.go:47` | Token scopes accepted at creation, never enforced |
| Medium | autoreports | `internal/worklog/command/mcp.go:118`, `internal/mcp/tools/worklog_log.go:79` | Unauthenticated MCP with owner credentials and arbitrary-path write |
| Medium | ralvafi | `account/tag/service.go:89-140` | A grantee on one profile can change owner-wide tags |
| Low | repuestos | `internal/apiserver/apiserver.go:194` | Unauthenticated `/metrics` |
| Low | ralvafi | `account/profile/rest/grants.go` | Account enumeration through grants |
| Low, PLAUSIBLE | ralvasend | `notifier/operatorauth/operatorauth.go:196` | Operator console has no per-role check |

Check separately: repuestos lacks `WithBearerSession()`, so SPA sessions may be rejected.

## Other projects: Medium and Low

| Sev | Where | Issue |
|---|---|---|
| Medium | uns `ansible/playbooks/group_vars/control_plane/vars.yml:42,69` | Committed identity JWT secret used in cloud deploy; empty secret accepted |
| Medium | uns `internal/unsmcp/mcpserver/server.go:103` | MCP fails open without `MCP_API_KEY` |
| Medium | secrets in git | uns history `3cb44c4b` (write-JWT secret, rotate); uns `.mcp.json:18` (expired JWT); plc-platform history `ee580bff` (third-party relay token, liveness unknown) |
| Medium | openplc `ops/compose/docker-compose.dev.yml` | Same shape as C1; runtime TLS verification off by default |
| Medium | mando `deploy/owner/docker-compose.yml:34` | `docker.sock` in the agent container |
| Low | blackboard, uns, go-pkg, desaparecidos, agent-runtime, openbao | Open demo dashboard; JWT expiry not required; OPC UA security mode None; unescaped name search over personal data; open without API keys on loopback; internal listener without TLS |
| Low | uns | `GO-2026-6278` in gorilla/websocket v1.5.3: bump |

A committed development `ENCRYPTION_KEY` from the uns compose file appeared in a review tool's
output. Treat it as exposed and rotate it anywhere it is reused.

## Signing and cryptography

| Use | Current | Note |
|---|---|---|
| Access tokens | Ed25519 in ralvapass; HS256 also supported | Sound today; not post-quantum |
| Passwords | bcrypt default in ralvapass; Argon2id available | Switch the default |
| Data at rest | AES-256-GCM for TOTP secrets | Add AAD |
| Transport | Often plaintext inside compose networks | Add TLS or isolate |
| Harvest now, decrypt later | No long-lived data under asymmetric crypto found in ralvapass | Transport is the exposure; not assessed elsewhere |

Post-quantum background:
`libraries/ralvarez-go/identity/docs/guides/post-quantum-and-ai-cryptography-risk.md`.

## Not covered

- identity: org delegation and approvals, migrations 046-053, CLI, memory adapters, `gin/audit.go`,
  `otel`.
- plc-platform bridges, workers and research; most of mando's handlers; agent-runtime proxies and
  sandbox; vtitan Python, ROS2 and ansible.
- Only skimmed or secret-scanned: openbao, homelab, remote-claude-code, desaparecidos, go-pkg,
  ralvarez.dev, kaucrow, strucgo-runtime.
- Worktrees and `.rename` copies; repositories that matched no auth or crypto search.
- No `pip-audit` or `npm audit`. Secret history was not scanned for the identity consumer apps.
