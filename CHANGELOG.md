# Changelog

All notable changes to this module are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the module adheres
to [Semantic Versioning](https://semver.org/).

## [3.16.0] - 2026-12-31

### Added
- **`invitation` vertical slice**: first-class user invitations with a dedicated
  `invitations` table (migration `057_invitations.sql`, RLS `pool_isolation`
  policy), `invitation/memory`, `invitation/postgres` (sqlc), and
  `invitation/storetest` conformance suite. Keeps `users` clean until an
  invitation is accepted and supports listing, revoking, resending (with token
  rotation), expiry auto-replacement, and pre-assigned application role IDs.
- **Root `identity` use cases**: `InviteUser`, `ResendInvitation`,
  `ListInvitations`, `RevokeInvitation`, `AcceptInvitation`,
  `ErrInvitationsNotConfigured`, and optional `MembershipGranter`.
  `AcceptInvitation` validates password policy (including email/name identity
  checks) before marking the invitation accepted so a weak password never burns
  the link.
- **Email & events**: optional `InvitationEmailComposer` /
  `ContextInvitationEmailComposer`, `LinkEmailComposer.InvitePath` (default
  `/accept-invite`), `DefaultEmailComposer.Invitation`, `FlowInvite`,
  `FlowAcceptInvite`, and events `user.invited`, `invitation.accepted`,
  `invitation.revoked`.
- **`identitytest`**: wires `invitation/memory` automatically (honoring
  `WithRequiredPool`).

## [3.15.0] - 2026-12-27

### Added
- **`mirror`**: `New` accepts `Option`s. `WithApplication(id, code)` scopes
  access-token validation to an application, and `WithOAuthAccessValidator`
  supplies the unscoped validator for OAuth 2.1 access tokens, so a locally
  validating client can back a remotely validating one. Existing calls are
  unchanged.
- **`identitytest/fakeidentity`** (nested module): an in-process HTTP/Connect
  fake of the identity service with accounts, scoped PATs, service callers,
  outages and call counts, so a consumer's tests run without a database.
- **`oauth`**: OAuth 2.1 refresh-token families can be listed and revoked as
  user/application-scoped grants (`Grant`, `DeviceInfo`, `ConsentView`,
  `ListUserGrants`, `RevokeUserGrant`, `RevokeAllUserGrants`,
  `ListGrantsByApplications`, `RevokeGrantInApplications`,
  `RevokeGrantsByApplications`), with migration `002` adding session metadata
  (`created_at`, `last_used_at`, `user_agent`, `ip`). `ExchangeCode` and
  `ExchangeRefresh` accept optional `DeviceInfo`. Revoking a grant forgets its
  remembered consent in the same transaction; `ListUserConsents` and
  `RevokeUserConsent` expose the consent lifecycle.
- **`auth`**: `Session` carries `SessionKind` and OAuth grant metadata
  (`ApplicationID`, `ApplicationName`, `ClientID`, `ClientName`, `Resource`,
  `Scopes`) so consumers receive the unified sessions list.

## [3.11.0] - 2026-12-18

### Added
- **`oauth`**: RFC 7009 refresh-token family revocation (`PathRevoke`,
  `Metadata.RevocationEndpoint`, `Store.RevokeRefreshToken`, `Service.Revoke`),
  implemented in `oauth/memory` and `oauth/postgres` using the existing queries.
- **`oauth`**: `ScopeAPI` (`"api"`) constant alongside `ScopeMCP*` and
  `ScopeOfflineAccess`.
- **`auth/jwt`**: `IsCompactJWT` helper and native validation of `client_id`-less
  OAuth 2.1 access tokens (accepted in `ValidateAccess` only when `aud` matches
  and `scope` is non-empty; `ValidateAccessForApplication` stays strict).

## [3.10.0] - 2026-12-17

### Added
- **`client`**: the identity surface an application depends on, split by capability
  (`Authenticator`, `Sessions`, `Passwords`, `SecondFactors`, `Passkeys`, `PATs`, `Users`,
  `Roles`) and the `Service` union. The identity service client satisfies it.
- **`mirror`**: a `client.Service` decorator that mirrors every account it learns about into an
  application-supplied store.
- **`identitytest/fakehttp`** (nested module): an in-process fake identity service with the
  OAuth2 token endpoint, the JWKS and the Connect procedures, signing real EdDSA tokens.

## [3.9.0] - 2026-12-15

### Added
- **`auth/jwt.Signer.SignOAuthAccess`**: issues signed OAuth 2.1 access tokens with client audience and resource claims without exposing internal `golang-jwt` dependencies to callers.
- **`identitytest.NewOAuthServer`**: self-contained OAuth 2.1 in-memory fake (`identitytest/oauth_server.go`) supporting `PKCE S256`, consent, authorization code exchange, and rotating refresh tokens.
- **`oauth.ExampleNewService`**: runnable `oauth` slice example (`oauth/example_test.go`) demonstrating `oauth/migrations.FS`, `oauth/memory`, `oauth/cimd`, and authorize/consent wiring.
- **ML-DSA WebAuthn ceremony test**: `auth/webauthn/adapter_test.go` verifies end-to-end `BeginRegistration`/`FinishRegistration` and `BeginLogin`/`FinishLogin` with `crypto/mldsa` (`ML-DSA-65`) and classical `ES256` fallback under `OfferMLDSA: true`.

## [3.8.1] - 2026-12-15

### Changed
- OAuth slice exports scope names (`Scope*`), error codes (`ErrorCode*`), `TokenTypeBearer` and endpoint path constants; the service uses them with shared error helpers instead of inline literals.

## [3.8.0] - 2026-12-15

### Added
- **OAuth 2.1 authorization server slice** (`oauth`): MCP-focused OAuth 2.1
  with PKCE `S256`, RFC 8414 metadata, RFC 8707 resource binding, RFC 9207
  `iss`, pre-registered clients, SSRF-hardened CIMD (`oauth/cimd`), rotating
  refresh tokens with family reuse revocation, consent, and memory/Postgres
  stores (`oauth/memory`, `oauth/postgres`, `oauth/migrations`).
- **`auth/jwt.Signer.SignClaims`** mints a JWS with the signer's algorithm and
  key id, so OAuth tokens use the same algorithm allow-list as access tokens.
- **`tokenhash.SumBase64URL` and `tokenhash.Equal`** for PKCE `S256`
  verification and constant-time comparisons.
- **Opt-in ML-DSA passkeys**: `webauthn.Config.OfferMLDSA` requests the
  ML-DSA-44/65/87 credential algorithms ahead of the classical fallback list.

## [3.7.0] - 2026-12-07

### Added
- **Crypto rotation and migration runbook**: `docs/guides/crypto-rotation-and-migration.md`.
- **Crypto imports are gated** (`internal/archtest`, `task arch:check`, now part of `task check`): outside the crypto
  packages only the recorded imports are allowed, and the list may only shrink. One conformance suite holds every
  algorithm of `jwt.Algorithms`.
- **`identity crypto preflight`** checks that every listed consumer accepts a new algorithm before the issuer switches.
  Consumers serve `jwt.PreflightHandler`; the test token (`Signer.PreflightToken`) is already expired and names no
  user, so it grants nothing. New: `PreflightVerifier`, `PreflightReport`, `PreflightSubject`,
  `Verifier.CheckPreflight`, `KeyedIssuer.CheckPreflight`.
- **`identity keys rotate`** (`init`, `publish`, `activate`, `retire`, `rollback`, `show`) rotates the signing key, or
  changes its algorithm, in a key directory that `jwt.LoadKeyDir` reads (`jwt.KeyDir`, `jwt.KeyDirManifest`). A key
  that may have signed a live token cannot be unpublished; private keys are mode 600, never printed or deleted.
- **`identity crypto reseal`** moves every stored TOTP secret and OAuth token to the current key version, bound to its
  owner, with `--dry-run`. It opens every value first and writes nothing if one cannot be read; it rewrites only what
  has not moved, by compare-and-swap, so it resumes and does not overwrite a concurrent write.
- **`identity crypto status`** counts, per pool, password hashes, sealed TOTP secrets, stored OAuth tokens, backup
  codes and live token digests by scheme and key version, and describes signing keys given as files or a JWKS, in
  table or JSON (`-o`). It refuses a database role that row-level security filters.
- **Stored digests name their scheme** (ADR 0012): `tokenhash.Scheme`, `SHA256`, `SchemeOf`, `Matches`,
  `ErrUnknownScheme`. A value without a label is SHA-256, which is still what is written. Service-account secrets are
  compared under the scheme their stored digest names.
- **Signing algorithms are selected by configuration** (ADR 0012). `auth/jwt` has a vetted list (`Algorithm`,
  `Algorithms`, `ParseAlgorithm`, `ParseAlgorithms`: `EdDSA`, `ML-DSA-44`, `ML-DSA-65`) and algorithm-neutral keys
  (`Signer`, `VerificationKey`, `VerificationKeySource`, `StaticVerificationKeys`, `GenerateSigner`, `NewSigner`,
  `ParseSignerPEM`, `NewVerificationKey`, `ParsePublicKeyPEM`, `NewVerificationJWKS`, `ParseVerificationKeys`).
  New: `KeyedConfig.Signer`, `Published`, `Accept`; `VerifierConfig.Accept`; `KeyedIssuer.SigningAlgorithm`,
  `SigningKeyID`, `AcceptedAlgorithms`; `Verifier.AcceptedAlgorithms`; `JWKSClient.VerificationKey`; `JWK.Pub`.
  `ParseJWKS` now skips an Ed25519 key whose `alg` names something other than `EdDSA`, and fails on a malformed
  `AKP` key.
  Existing configurations are unchanged: a `Verifier` without `Accept` takes EdDSA only. Unkeyed `JWK` literals no
  longer compile. `identity keys generate jwt` takes `--alg`, and `validate --jwt-key` reads any vetted algorithm.
- **ML-DSA access tokens** (RFC 9964, over `crypto/mldsa`), checked against the RFC examples. A prototype: nothing
  selects it by default, and an ML-DSA-65 token (4.9 KB) does not fit a cookie. Sizes and cost in
  `docs/designs/2026-12-04-ml-dsa-token-prototype.md`.

### Security
- **Sealed secrets are bound to their owner.** TOTP secrets and stored OAuth tokens are sealed with purpose, pool and
  user as additional data, under the labelled scheme `enc:v<N>:gcm-aad:` (ADR 0012). Unlabelled values are still read;
  `TOTPSealer.ResealFor` moves them. New: `auth.SecretBinding`, `auth.BoundSecretBox`, `auth.TOTPSecretBinder`,
  `TOTPSealer.SealFor`, `OpenFor`, `ResealFor`, `ErrSecretBindingRequired`. **BREAKING:** `TOTPSealer.Open` and
  `ValidateTOTPCode` do not read a bound value (use `OpenFor`, `VerifyTOTPCode`); releases before this one cannot read
  it, so upgrade every reader first and do not roll back past it; moving a user to another pool needs the secret
  resealed. A custom `SecretBox` without `BoundSecretBox` keeps sealing unbound.
- **A signed stateless ceremony verifies only in the scope it was begun in.** With `Config.CeremonySigningKey(s)` and no
  `CeremonyStore`, the MAC covers the pool and application on the context, so a transport need not carry them. Ceremonies
  signed before the upgrade are refused; they live for `Config.CeremonyTTL`.
- **BREAKING behaviour: `FlowOAuthCallback` is keyed by provider and client address.** One client can no longer exhaust
  social sign-in for the rest. The limit is no longer a global cap per provider; a transport must fill `DeviceInfo.IP`,
  or its calls share one budget per provider.
- **A canceled caller no longer aborts the JWKS refresh.** `JWKSClient.Key` runs one refresh at a time, outside its lock
  and detached from the caller's context (30s ceiling). A caller that gives up is answered from the cache, and a token
  with a fresh cached key no longer waits behind a slow fetch.
- **BREAKING behaviour: `ChangePassword` is throttled.** Wrong current passwords are counted per user by the attempt
  limiter (`auth.Service.VerifyPasswordThrottled`); a spent budget is `auth.ErrLockedOut`. A custom `Authenticator`
  without that method gets `ErrUnsupported`.
- **BREAKING behaviour: the service accounts of a suspended pool are refused.** `ServiceToken` and `AuthenticateCaller`
  check the pool. `ServiceTokensConfig.Pools` (`PoolStateReader`) names the reader; left nil it is `Applications` when
  that can read pools, as `org.Service` does, and otherwise `NewServiceTokens` fails with `ErrMissingDependency`.
- **BREAKING behaviour: an email-first passkey login without user verification asks for TOTP.** A user with TOTP gets
  `NeedsTwoFA` and a pre-auth token, to finish with `CompleteTwoFA`; the After-login hooks wait for it. The adapter
  reports the flag through the new optional `auth.VerifiedLoginPort`; a `WebAuthnPort` without it counts every assertion
  as unverified. `identitytest.Passkey` gains `SkipUserVerification`.
- **Adding a sign-in method can require a fresh session.** New `GenerateTOTPFresh`, `EnableTOTPFresh`,
  `BeginWebAuthnRegistrationFresh`, `FinishWebAuthnRegistrationFresh` and `Config.FreshAgeEnrollment`; they refuse stale,
  impersonated and personal-access-token callers. The gin passkey routes use them. The user-id variants are unchanged:
  a consumer with its own TOTP routes must switch.
- **BREAKING behaviour: a personal access token passes the application entry gate.** With `Deps.Entry` wired and an
  application on the context, `AuthenticatePAT` refuses an owner who may not enter with `auth.ErrNotMember`, and the gin
  middleware answers it with 401. Before, a pool-scoped token admitted a user to an invite-only application.
- **BREAKING behaviour: an email-change token confirms only the address it was mailed to.** The token carries the digest
  of the address (`auth.Service.IssueBoundOTT`, `auth.OTTBoundTo`), and the write is guarded
  (`user.PendingEmailManager`, `user.PendingEmailFieldUpdater`). Links issued before the upgrade stop working: request
  the change again. A custom `Accounts`, `Authenticator` or `user.FieldUpdater` without the new methods gets
  `ErrUnsupported`.
- **A new password cancels a pending email change.** Password change, password reset and the OAuth claim of a pending
  account clear the pending address and revoke the unused email-change, magic-link and email-code tokens. A confirmed
  email change also revokes the links mailed to the old address.

### Added
- **A service-account epoch in the revocation projection.** `auth/valkey.Revocation` gains
  `RevokeServiceAccountInvalidBefore` and `ServiceAccountInvalidBefore`, over a new key family
  `revoked:sa:<account id>:invalid_before` (same value and TTL rules as `revoked:user:<id>:invalid_before`, its own prefix
  so an id is never read as the wrong kind of subject). identity writes it on a secret rotation and on revoking the
  account, so a verifier that checks service tokens locally honours both the way it honours a sign-out-everywhere. Additive:
  `auth.RevocationChecker` is unchanged, and a verifier that does not read the new family behaves as before.

### Changed
- **The auth sentinels live in `auth/errors.go`.** The 39 sentinel errors were declared at the top of `auth/auth.go`,
  between the package doc and the ports; they now have their own file, as `org/errors.go` already did, so a caller
  finds them without reading the port file. No identifier, message or wrapping changed.

## [3.4.0] - 2026-11-07

### Fixed
- **A burst of correct sign-ins no longer locks the account out.** The attempt gate counted every password attempt before the
  hash was verified and reset the counter only after a success, so N concurrent sign-ins with the right password pushed the
  count past `Config`/limiter's maximum and the ones above it were refused with `ErrLockedOut` (63 of 206 at 16 clients in the
  benchmark). Password sign-ins now count **failures** (after the verification) and serialize the attempts of one address and
  client IP (`keyLock`), which keeps parallel guessing inside the same limit — 20 concurrent wrong guesses still verify exactly
  the maximum — without charging the winners. `AttemptGate` is still exported and implemented, but the service no longer
  consults it. See [the change note](docs/changes/2026-11-03-login-attempts-count-failures.md).

### Added
- **A lockout says how long to wait.** `auth.LockedOutError` wraps `ErrLockedOut` with the rest of the attempt window
  (`RetryAfter()`), and `Service.CheckAttempts` returns it when the limiter reports the window through the optional
  `auth.AttemptWindowReporter` — implemented by the Postgres throttle (new `AuthAttemptRetryAfter` query), the Valkey one (the
  key's TTL) and the in-memory one. `errors.Is(err, ErrLockedOut)` still matches, so every existing classifier keeps working; a
  transport turns the duration into `Retry-After` (HTTP) or a `RetryInfo` (gRPC).
- Personal access tokens with permission scopes: `pat.PersonalAccessToken.Permissions`, `identity.CreatePATWithPermissions`, and
  `auth.Claims.Scopes` (the codes `AuthenticatePAT` returns). A scope narrows the owner's permissions and never grants one
  (`pat.ErrPermissionDenied`), an empty list keeps the owner's full set, and a malformed code is `pat.ErrInvalidPermission`. Migration
  054 adds `personal_access_tokens.permissions`. A token also carries its own budget (`CreatePATSpec`, `pat.MaxRateLimit`,
  `Config.PATRateLimiter`, `pat.ErrRateLimited`, `identity.NewMemoryPATLimiter`), migration 055 adding
  `personal_access_tokens.rate_limit_per_minute`. The `identitygin` enforcement and the contract/`identityclient` propagation
  follow. See [the change note](docs/changes/2026-11-02-pat-permission-scopes.md).
- Domain events through an outbox, off by default: `identity.Event`, `identity.EventWriter` (the v1 catalog: `user.registered`,
  `user.email_verified`, `user.password_reset`, `user.suspended`, `user.reactivated`, `user.totp_enabled`, `user.totp_disabled`,
  `user.deleted`, `impersonation.started`, `impersonation.ended`),
  the optional `Deps.Transactor` (ADR 0006), `identity.WithEvents` and `identity/outboxevents`, the adapter to the outbox kit. Every
  use case in the catalog appends its event in the same transaction as the state change; `New` refuses a writer without a transactor
  (`ErrEventsNeedTransactor`). `identitytest.WithOutboxEvents()` wires the in-memory outbox for a consumer's tests. See
  [the change note](docs/changes/2026-11-02-identity-events-through-outbox.md).
- `Config.FreshAgeTOTPDisable`, `Config.FreshAgeEmailChange` and `Config.FreshAgeDeleteAccount`: a window of its own for each of
  `DisableTOTPFresh`, `RequestEmailChangeFresh` and `DeleteAccountFresh`. Zero inherits `Config.FreshSessionAge`, a negative value
  disables the check for that action. Defaults are unchanged: every window is 15 minutes unless configured otherwise.

### Changed

- **Breaking:** the module path is `go.ralva.dev/identity/v3` (was `go.ralvarez.dev/identity/v3`); every import changes. The old host keeps serving the earlier tags. Minor bump.
- The three fresh actions above read their own window instead of `Config.FreshSessionAge`. Linking, unlinking, impersonation and
  the OAuth link still use `Config.FreshSessionAge`. A deployment that sets nothing sees no change.
- The backlog is one file per item now: `docs/backlog/project.md` plus one file per item under `pending/`, `active/`, `done/` and `archive/`, with the item id in the filename. `docs-architect` 1.1.0 documents both layouts (this one and the list). Documentation only: no runtime change.

### Decided
- [ADR 0011](docs/adr/0011-outbox-as-built.md) is accepted: it records `go.ralva.dev/outbox` as built (Relay and Queue, fixed
  tables, text ids, the failure and ordering rules) and accepts [ADR 0003](docs/adr/0003-shared-outbox-kit.md) as refined by it, so
  0003 is accepted too. Documentation only.

## [3.0.1] - 2026-10-31

### Security
- `go-jose/go-jose/v4` upgraded from v4.1.4 to v4.1.7 (GHSA-mgcc-cww5-fp2q, high; GHSA-vvm8-gf78-28g4 and GHSA-4w3g-jfj2-cw2q, medium). The module is an indirect dependency.

## [3.0.0] - 2026-10-31


### Decided
- Stored tenant counters (`pool_count`/`application_count`) are rejected; the quota keeps counting under the tenant row lock. No migration 053 for it. See [the change note](docs/changes/2026-10-30-reject-stored-counters.md).
- There is no `identity ensure-admin` command: `identity.Service.EnsureRootAdmin` is the deployment's start-up call, because the CLI cannot build an `identity.Service` without stubbing six of the ten ports `New` requires (the bootstrap uses only the user store, the auth store, the permission cache and the hasher). See [the change note](docs/changes/2026-10-30-bootstrap-in-the-consumer.md) and [ADR 0010](docs/adr/0010-tenant-layer-implementation-decisions.md), which also records the root's derived codes, the 1-55 character tenant code, the root tenant being unsuspendable and the audit-before-`CHECK` rule.

### Changed
- The dependencies moved to the vanity path: `go.ralva.dev/corekit` v0.5.0, `email` v0.6.0, `pgkit` v0.12.0, `ratelimit` v0.7.0 and `repokit` v0.2.0.
- **Breaking:** the module path is `go.ralvarez.dev/identity/v3` (was `github.com/ralvarezdev/identity/v2`), per ADR 0005; every import of the module changes. Nothing is tagged yet: the vanity domain does not resolve and the consumers are not migrated. See [the change note](docs/changes/2026-10-31-module-path-v3.md).

- `ValidateTenantCode` (and so `CreateTenant`) returns the new `org.ErrInvalidTenantCode`, whose message says 1-55 characters; it wraps `ErrInvalidCode`, so `errors.Is(err, ErrInvalidCode)` still matches.
- `SuspendTenant` refuses the root tenant with `ErrRootTenantProtected`, whose message now reads "cannot be deleted or suspended"; `ResumeTenant` stays allowed. See [the change note](docs/changes/2026-10-30-root-tenant-not-suspendable.md).

- The diagram sync tool lives in [`repokit`](https://github.com/ralvarezdev/repokit) v0.1.0 now: `go.mod` pins it with a `tool` directive, `task diagrams` and `task diagrams:check` run `go tool diagrams`, and the local `cmd/diagrams` is gone. The marker contract and the behavior are unchanged. See [the change note](docs/changes/2026-10-30-adopt-repokit-diagrams.md).
- **Breaking:** the `tenancy` package and its adapters are now `org` (`identity/v2/org`, `org/postgres`, `org/memory`, `org/storetest`), the first step of ADR 0009. The sentinel errors read `org: …`; `identitytest.WithTenancyStore` is `WithOrgStore` and the `Tenancy` fields of the harness are `Org`. Nothing else changes. See `docs/changes/2026-10-30-rename-tenancy-to-org.md`.
- Migration 044 renames `applications.is_system` to `is_root`, and `tenancy.Application.IsSystem` becomes `IsRoot` (breaking for code that reads or sets it): `root` names what is seeded and protected, `system` is kept for what may be done, and `platform` only for the `BYPASSRLS` database role. `ErrApplicationProtected` now reads "root application cannot be deleted".
- `migrations/rls/enable.sql` now also runs `FORCE ROW LEVEL SECURITY`, so the policies bind the table owner: a role that owns the tables and has no `BYPASSRLS` is held to the pool policy, and a data migration, backfill or dump must run as the platform role (or between `rls.Disable()` and `rls.Enable()`). It is also repeatable (`DROP POLICY IF EXISTS pool_isolation` before each `CREATE POLICY`), which replaces a hand-written policy of that name. `rls.Disable()` adds `NO FORCE`. `rls.Enable()` with no argument is still the core area.
- **L0-14:** `identitygin` renamed `Tenant`/`Tenants`/`NewTenants` to `HostApplication`/`HostMap`/`NewHostMap` (and `Tenants.Tenant` to `HostMap.Lookup`), added the `ApplicationSource`/`ApplicationIdentity` port, `HostRef`, `NewHostMapFromSource` and the S1 `StaticApplicationSource`; `identitygin` never reads the database. The map is host → application, not a business tenant. See [the L0-14 note](docs/changes/2026-10-29-host-map-and-application-source.md).
- **L0-9:** the `auth` store now filters every pool-scoped read and write by the `pool_id` on the context, in SQL and in the memory adapter, so a row of another pool is "not found" or unchanged even with the policies off. The RBAC queries filter the role's and permission's own pool, credentials and backup codes carry their pool in memory, and the token/trusted-device revocations, OTT consumption and account touch are pool-scoped too. `auth/storetest` runs the `OtherPoolIsolation` case (and the trusted-device equivalent) and the matrix row moved into `RunAttackMatrix`. No migration: the columns already existed. Platform retention (`PruneTokens`) and the pool-keyed `auth_attempts` stay unscoped by design. See [the L0-9 note](docs/changes/2026-10-29-auth-store-pool-filters.md).
- An access token minted while the context carries an application now writes `client_id` (the application id) and uses that application's code as `aud`; it is accepted only while the call acts for the same application. `ValidateAccess` reads the scope, and a token of another application (or one without `client_id` in strict mode) is `auth.ErrApplicationMismatch`, joined with `auth.ErrTokenInvalid`. A deployment that never sets an application is unchanged. `jwt.Verifier.ValidateAccessForApplication` is the resource-server form; `ValidateAccessFor` keeps its audience-only contract when the context carries no application. The pool becomes required with `auth/postgres|memory.WithRequiredPool()` and the application with `RequireApplication()`.
- **Breaking:** the personal access token, service account and membership stores now filter every read, list, count and write by the pool on the context, with the policies on or off: a row of another pool is "not found" and a write against it changes nothing. **Migrations 034-037** add `pool_id` to `personal_access_tokens`, `service_accounts` and `app_memberships`, backfill it from the parent and pin it with a composite foreign key, so a direct `INSERT` into those tables must set it (the stores do). `WithRequiredPool()` is available on the three stores (Postgres and memory), and an unscoped call acts in the default pool as before. `tenancy` keeps its platform operations unscoped (pools, `CreateApplication`, `RepointApplication`, and `GetApplicationByCode`, the lookup that resolves an application's pool) and gains `tenancy.ErrUserNotFound` for a membership that names a user of another pool; `Service.CanEnter` scopes the context itself. The row-level-security policies on the three tables compare their own `pool_id` instead of asking the parent. **Migrations 038 and 039** complete the rule for the other ten pool-scoped tables: `access_tokens`, `refresh_tokens`, `one_time_tokens`, `backup_codes`, `webauthn_credentials`, `trusted_devices`, `roles`, `permissions`, `role_permissions` and `user_roles` copy their parent's pool and pin it with a composite foreign key, every policy is now one equality (no subquery left), and the inserts derive the pool from the parent. Two writes the schema used to allow are now refused: a role granted to a user of another pool, and a role paired with another application's permission (`user_roles.user_id` had no foreign key at all).
- **Migrations 032 and 033:** `users.email` and `pending_email` become `text` (they were `citext`) and a trigger keeps them lower case on every write. The stored addresses are lower-cased once. Plain SQL that compared them case-insensitively must pass lower case; a write with capitals is stored lower case and a duplicate by case is still a unique violation. See the upgrade guide for the three consumers that write or match addresses themselves.
- The Postgres stores (`user`, `auth`, `pat`, `tenancy`, `serviceaccount`) build their queries over `pgkit.ContextDB` (requires `pgkit` v0.10.0): a call made inside `pgkit.Transactor.WithinTx` joins the transaction in its context, and a call outside runs on the pool as before. `SaveBackupCodes` and `RepointApplication` join an outer transaction instead of opening their own. No use case opens a transaction yet; `Deps.Transactor` and the outbox follow.
- **Migration 031:** `audit_events` gains a nullable `pool_id` (backfilled from the actor's pool, else the default pool) and an index. `RecordAudit` stores the context's pool and `ListAudit` returns only that pool's events; a `NULL` row (platform event) matches no pool. `PruneAudit` still prunes across pools. A pool can no longer read another pool's audit rows.
- The password-login and step-up limiter keys carry the context's pool (`login@<pool>:`, `stepup@<pool>:`), so the same address in two pools has two budgets. The default pool keeps the plain `login:`/`stepup:` keys, so a single-pool deployment keeps its counters; other pools start from zero once.
- **Breaking:** the user store scopes every read and write by id to the pool on the context (`FindByID`, `FindByIDs`, the targeted writes, `Update`, `CountUsersWithRole`); an id from another pool is `user.ErrNotFound`, and `Update` of such an id changes nothing. Before, a call scoped to one pool could read and change a user of another. The in-memory and Postgres stores both run the new `OtherPoolIsolation` conformance case.
- `sqlc.yaml`: the `user` section lists only the migrations that shape `users` and `user_roles` (generated models 21 → 10), completing the per-slice scoping; no behaviour change.

- `user.NewEmail` takes its canonical form from the `email` kit (`email.CanonicalAddress`, v0.5.0): trimmed, NFC, lower-cased and with an internationalized domain in punycode; identity keeps its own stricter format check. A display name, a comment or a quoted local part is refused.
- Tenancy's lifecycle methods are no longer deprecated: `DeletePool`, `RepointApplication`, `DeleteApplication` and `SuspendMembership` are supported, documented and tested. They are the end of the lifecycle (retire a pool or application, move one between pools, suspend a membership without revoking it); there is no replacement, so keeping them is the honest state.
- `Deps.Accounts` defaults to `Deps.Store` when it implements `auth.AccountStore`, so a deployment no longer passes the same Postgres store twice; `Config.DisableAccounts` leaves linked accounts out. OAuth still needs an account store, and `New` reports the same error when neither is wired.

- **Behaviour:** a new password may not contain the account's email, its local part, its name, or a word of either at least `MinIdentityFragmentLen` (4) characters long, with case and accents folded, so "Ana Pérez" is refused by `anaperez` or `ANAPEREZ`; it returns `auth.ErrPasswordDenied` (422 in `identitygin`). It applies wherever a password is set — `Register`, `CreateUser`, `ChangePassword`, `ResetPassword` and `EnsureAdmin` — and never on login, so existing passwords keep working. On the reset path the account is unknown until the token is consumed, so a refused password burns the link and the user must request another. A three-letter name ("Ana") is deliberately not checked.
- **Breaking:** the password lockout is keyed by address **and client IP** (`login:<email>|<ip>`, from `DeviceInfo.IP`) instead of the address alone, so a third party who knows an address can no longer lock its owner out from another one. `LoginThrottle`'s `CheckAttempts`, `RecordFailure` and `ResetAttempts` take the client IP as a second argument, and the limiter keys of an email login carry it. An empty IP keeps the account-wide key of earlier versions. The IP must be trustworthy — behind a proxy, configure trusted proxies (`identitygin.TrustProxies` and `CheckTrustedProxies`) — or a client rotates the key. A distributed attacker, or one with a large IPv6 prefix, is no longer capped per account: 2FA, the password policy and edge limits cover that case until a step-up challenge exists.
- **Breaking:** `migrate.Status` takes the same variadic slices as `Up` and returns `[]migrate.SegmentStatus` — the core first and then the slices in dependency order, each with its name, version table, highest applied version and per-migration state — instead of `[]*goose.MigrationStatus` of the core alone. Nothing outside the module inspected that list.
- The After-login hooks (`identity.WithAfterLogin`) now fire for every passkey sign-in (`FinishWebAuthnLogin`, `FinishWebAuthnLoginFor` and `FinishDiscoverableWebAuthnLogin`), as they already did for a password login and for a completed second factor.
- **Breaking:** `identity.New` now takes `identity.Deps` and `identity.Option` values (`New(deps, opts...)`) and returns `(*Service, error)` instead of eighteen positional arguments that panicked on a nil port. `identity.With(fn)` adjusts the configuration before the service is wired; options are the registration seam the hooks work builds on.
- Developer tooling: `task vuln` (`govulncheck`) is part of `task check`, a `goleak` `TestMain` guards the root package, `mise.toml` pins Go 1.27.3 (12 standard-library advisories in 1.27.1) and betteralign 0.15.4 (0.15.1 cannot read Go 1.27.3 export data), and `golang.org/x/net` is 0.62.0. `go.mod` still says Go 1.27.1.

### Removed
- The unused `github.com/Masterminds/squirrel` tool pin (`tools.go`, `go.mod`): the SQL lives in `queries/*.sql` and sqlc.

- **Breaking:** `org.DefaultPoolID` and `org.DefaultApplicationID`; the ids live in `scope` (`scope.DefaultPoolID`, `scope.DefaultApplicationID`), the package every store already uses when a call carries none, and `org` no longer re-exports them.
- **Breaking:** `identity.RoleMemberCounter`; the role-member count now comes from the user store as `user.RoleMemberCounter` (`CountUsersWithRole` on `user/postgres`, which owns the RBAC join). `ProtectLastAdmin` falls back to scanning the user list when the store cannot count, as the in-memory adapter does. A custom store implements it on the user store instead of the auth one.

- **Breaking:** the deprecated forms, in favor of their replacements: `identity.NewFromDeps` (`New`), `Service.RequestEmailChange` (`RequestEmailChangeFresh`), `Service.DisableTOTP` and `Service.DeleteAccount` (`DisableTOTPFresh`, `DeleteAccountFresh`, which authorize with the access token's `auth_time`), `authjwt.New` (`NewChecked`), `KeyedConfig.LegacySecret` and the HS256 verification path (an asymmetric issuer and the verifier reject HS256), and `Service.FinishWebAuthnRegistration`/`FinishWebAuthnLogin` on `auth.Service` and `identity.Service` (the `For` variants, which check that the ceremony belongs to the user).
- `auth.TOTPBackupCodeLength` and `scope.WithApplicationName`, which had no caller.

### Added
- The three go-architect style guards (no one-line function bodies, no separator comments, no inline interfaces): `scripts/check-no-*`, `task check:style`, run by `task check` and by CI. See [the change note](docs/changes/2026-10-30-style-guards.md).
- `identitytest.RunTenantMatrix` and `NewMultiPoolPostgresPolicies`: the tenant rows of the attack matrix over Postgres with the real row-level-security policies, the application's stores on a role they apply to and the platform's work on a `BYPASSRLS` role. See [the change note](docs/changes/2026-10-30-tenant-matrix-real-policies.md).
- `migrate/audit/code_shape.sql`: a read-only audit of the pool and application codes that break the code shape, ignoring a deleted application's `:<id>` tombstone. Run it as the platform role before any `CHECK` on those columns. See [the change note](docs/changes/2026-10-30-code-shape-audit.md).
- `migrate/audit/tenant_quota.sql`: a read-only audit of the live tenants whose live pools or applications already pass their ceiling, the measurement the `DefaultTenant` ceiling waits on before any migration 053. Deleted tenants, deleted rows and the exempt root tenant are left out. See [the change note](docs/changes/2026-10-30-tenant-quota-audit.md).
- Migration 053: `user_pools_code_shape` and `applications_code_shape`, the `CHECK` that gives the pool and application codes the shape the Go side enforces (1-63 characters of `a-z`, `0-9` and `-`, no leading or trailing `-`), after `migrate/audit/code_shape.sql` came back empty on every deployment with the pools model. A deleted application's `:<id>` tombstone is stripped before the check, so it stays legal. A deployment that still holds a bad code fails the migration instead of carrying a constraint its data does not meet. See [the change note](docs/changes/2026-10-30-code-shape-guards.md).
- `identity audit code-shape` and `identity audit tenant-quota` (`--dsn`/`IDENTITY_DSN`): the two read-only audits over the embedded queries (`migrate.AuditQuery`), as a table plus the row count. The command refuses a role the policies apply to, so a filtered read cannot pass for a clean result: give it a superuser or a `BYPASSRLS` DSN. See [the change note](docs/changes/2026-10-30-cli-audit.md).
- `org.Service.EnsureRoot` seeds the root tenant's pool and protected application (adopting what the root tenant already holds, the race loser adopts the winner's row, `org.ErrRootCodeConflict` for a squatted code), with `org.TenantPoolNamer` (`NameTenantPools`, Postgres and memory, with a conformance row) and `identity.Service.EnsureRootAdmin`, the shared bootstrap that then makes the first administrator in the root pool. No migration. See [the change note](docs/changes/2026-10-30-ensure-root.md).
- Migration 052: three integrity guards. A deleted pool, tenant or application cannot be restored (`deleted_at` going
  back to `NULL` is refused with `23514` to **every** role); `tenants.code` carries the 1-55 character shape the derived
  codes need (`tenants_code_shape`); and an application's `pool_id` moves only inside its tenant (SQLSTATE `IDT01`,
  answered as the new `org.ErrCrossTenantRepoint` by the Postgres and in-memory stores, with a conformance row). See
  [the change note](docs/changes/2026-10-30-tenant-integrity-guards.md).
- `SuspendTenant` and `ResumeTenant` close and lift every pool of a tenant in one store call when the repository implements `org.TenantPoolSuspender`/`org.TenantPoolResumer` (`SuspendPoolsByTenant`/`ResumePoolsByTenant`, Postgres and memory), so a tenant suspension or resume is all or nothing instead of one transaction per pool; the per-pool audit and credential revocation stay, and the per-pool path remains for a repository without the capability. See [the change note](docs/changes/2026-10-30-tenant-suspension-atomic.md).
- Migration 051: three guards. `applications.is_root` changes only for a superuser or a `BYPASSRLS` role, and a root application lives only in a pool of the root tenant (`org.ErrRootApplicationPool`); `audit_events` is append-only **by trigger** (`UPDATE`, `DELETE` and `TRUNCATE` refused to every other role), so the trail holds even when a deployment skips `roles.AuditAppendOnly`; and `user_pools.suspended_reason` cannot be blank. See [the change note](docs/changes/2026-10-30-platform-and-audit-guards.md).
- `identity validate --multi-pool` now checks the platform credential too (`--platform-dsn`): `platform-role` (it must be a superuser or have `BYPASSRLS`, or retention deletes nothing), `platform-separation` (not the application role and not a role the application inherits, `pg_has_role`), and `platform-privilege` (it can read `tenants`, `user_pools` and `audit_events` and delete from the trail). Without `--platform-dsn` the three lines are skipped. `TableState.CanDelete` and `Catalog.IsMember` are the new reads. See [the change note](docs/changes/2026-10-30-platform-pair-checks.md).
- `org.Service.RenameTenant` and `org.TenantRenamer` (Postgres and memory): a tenant renames itself (`tenant:update`), the platform and the root tenant rename any, a context scoped to another tenant is `ErrTenantMismatch` and a blank name `ErrInvalidName`. A self-rename audits `tenant.update` in its own admin pool; the platform's rename audits both. See [the change note](docs/changes/2026-10-30-tenant-rename.md).
- Migration 050: the quota holds for every writer. Two `BEFORE INSERT` triggers (`user_pools`, `applications`) lock the tenant, count and refuse past `max_pools`/`max_applications` with SQLSTATE `IDQ01`, which the store answers as `org.ErrTenantQuotaExceeded`; the root tenant is exempt. A direct `INSERT` — a bug, a job or a tenant-scoped connection — can no longer pass the ceiling. See [the change note](docs/changes/2026-10-30-tenant-quota-guard.md).
- Migration 049: a guard on `tenants` (ADR 0009, decision 13). A connection whose tenant setting is the row's can no longer change the tenant's `max_pools`, `max_applications`, `code`, `deleted_at`/`deleted_by`, `admin_pool_id`/`default_pool_id` or its id; renaming the tenant stays allowed, because the catalog grants `tenant:update`. A superuser or a `BYPASSRLS` role keeps the row, and `SetTenantQuotas` and the tenant soft delete now answer `org.ErrPlatformRoleRequired` when the guard refuses. See [the change note](docs/changes/2026-10-30-tenant-ceiling-guard.md).
- The tenant attack rows of ADR 0009 in `identitytest.RunAttackMatrix`: a tenant administrator of A cannot read a pool or an application of B by id (`org.ErrPoolNotFound`, `org.ErrApplicationNotFound`, `org.ErrTenantMismatch`), concurrent creations stop exactly at the quota, a tenant cannot create, delete, suspend or set the ceiling of a tenant (`org.ErrPlatformOnly`, a new structural guard; the root tenant's context is the operator's), and the root tenant is not deletable. `Service.GetPool` refuses a pool of another tenant when the context names one. The root tenant's quota exemption is the conformance row; moving a pool between tenants stays the `tenant_id` trigger.
- Platform audit of tenant actions (ADR 0009): `CreateTenant`, `DeleteTenant`, `SuspendTenant`, `ResumeTenant` and `SetTenantQuotas` write `tenant.create|delete|suspend|resume|quota` through the existing `org.Auditor` into the root tenant's pool **and** the target tenant's admin pool (once, and skipped while the root tenant has no pool, before `EnsureRoot`). The detail carries the tenant id, the code, the reason and the ceilings.
- The tenant permission catalog (ADR 0009): `org.Permission`, the tenant codes (`pool:create`, `pool:delete`, `application:create`, `tenant:update`) and the system ones (`system:tenant:create|delete|suspend|list|quota`), `ParsePermission`/`ErrInvalidPermission` (two segments, or three with `system` first), `IsSystemPermission`/`IsTenantPermission`, and the two catalogs as copies.
- Tenant quotas (ADR 0009): `CreatePool` and `CreateApplication` lock the tenant row, count its live pools or applications and answer `org.ErrTenantQuotaExceeded` past `max_pools`/`max_applications`; the root tenant is exempt and the two pools plus the console a tenant is born with already count. `Service.SetTenantQuotas` (platform-only) with `ErrInvalidQuota`. Concurrent creations at the ceiling are covered in memory and on Postgres.
- The tenant lifecycle (ADR 0009): `org.TenantWriter` with an atomic `CreateTenant` (the row, the `<code>-admin` pool, the `<code>-default` pool and the `<code>-console` application in the admin pool), `DeleteTenant` (refused with `ErrRootTenantProtected` for the root tenant and `ErrTenantInUse` while it owns other pools or its two hold users or applications beyond the console), and `SuspendTenant`/`ResumeTenant` as "suspend every pool". `TenantAdminPoolCode`/`TenantDefaultPoolCode`/`TenantConsoleCode`, `SetTenantQuotas` on the store, `ErrInvalidQuota`, and the paged `ListPoolsByTenant`.
- `org.Tenant` and its read port `org.TenantReader` (`GetTenant`, `GetTenantByCode`, a paged `ListTenants`, and the `Service` wrappers), implemented by the Postgres and in-memory stores and covered by the shared conformance suite. `org.ErrTenantNotFound` answers an unknown tenant, including on `CreatePool`, which now derives the tenant from the context; `CreatePool` without one still joins the default tenant. `org.DefaultMaxPools`/`DefaultMaxApplications` and `ValidateTenantCode` (55 characters, so the derived codes fit). The memory store seeds the default and root tenants as migration 048 does.
- `org.Pool.TenantID` (a pool created without one joins the default tenant) and `org.Service.ScopePool`, which scopes a context to a pool and to the tenant read from its row and refuses a context that names another tenant with `org.ErrTenantMismatch`.
- The tenant on the context (ADR 0009): `scope.WithTenant`, `Tenant`, `HasTenant`, `RequireTenant`, `ErrNoTenant` and `TenantSetting` (`app.tenant_id`, set only when the context carries a tenant; there is no default tenant). The five Postgres stores set it under `WithRowLevelSecurity()`. `rls.Enable` adds `tenant_isolation` on `tenants` and widens `pool_isolation` on `user_pools` to its own pool or every pool of its tenant; `rls.Area.Isolation` and `IsolationPolicy` describe a table whose policy is not the pool-column equality, and `validate --multi-pool` checks them. Re-apply `rls.Enable()` after upgrading.
- Migration 048, the tenants (ADR 0009): `tenants` with `admin_pool_id`, `default_pool_id` and per-tenant quotas, `user_pools.tenant_id` (default: the default tenant), the seeded `org.DefaultTenantID` and `org.RootTenantID`, a backfill that puts a pool holding a root application in the root tenant and every other pool in the default tenant, and a tenant-aware version of the `user_pools` guard (`tenant_id` never changes; a connection whose `app.tenant_id` is the pool's tenant may rename or delete it). The migration refuses a root application in the default pool.
- Migration 047: the `user_pools` guard trigger also refuses a change to `name`, `deleted_at` or `deleted_by` from a role that is neither a superuser nor `BYPASSRLS`; `RenamePool` and `DeletePool` answer `tenancy.ErrPlatformRoleRequired`. Renaming or deleting a pool through the application role no longer works; use the platform role.
- `identity.NewPoolAuditor` and `WithPoolAuditActor`: the `tenancy.Auditor` adapter over an `auth.AuditRecorder`, so `SuspendPool` and `ResumePool` leave `pool.suspend` and `pool.resume` events in the affected pool's audit trail.
- Migration 046: a trigger on `user_pools` that refuses a change to `suspended_at`, `suspended_reason` or `allow_shared` from a role that is neither a superuser nor `BYPASSRLS`; the Postgres store reports it as `tenancy.ErrPlatformRoleRequired`. Changing the sharing ceiling through the application role no longer works; use the platform role.
- Pool suspension (migration 045): `user_pools.suspended_at` and `suspended_reason`, `tenancy.Pool.Suspended()`, the optional `PoolSuspender` port with `Service.SuspendPool`/`ResumePool`, `ErrPoolSuspended` and `ErrSuspensionReason`, `tenancy.WithAuditor`, and `RevokeAllByPool` on the auth and PAT stores behind `identity.CredentialRevoker.RevokePool`. `CanEnter` refuses a user of a suspended pool.
- Service accounts, L0-10 (migration 043): rotation overlap (`RotateSecretKeepPrevious`), `RevokeAllForApplication`, the legacy client id migration (`PrefixAccounts`, `identity service-accounts prefix`), `AuthenticateDetailed`, `serviceaccount/memory` and `serviceaccount/storetest`. `identity.ServiceTokens` (`ServiceToken`, `AuthenticateCaller`), `KeyedIssuer.IssueServiceToken`, `Verifier.PeekSubject` and `FlowServiceToken`.
- Service accounts, L0-10 first piece: `serviceaccount.Create` builds the client id as `<pool id>.<random>` from the pool on the context; `FormatClientID`, `ParseClientID`, `IsLegacyClientID` and `WithLegacyClientIDs`. `Authenticate` looks an id up only in the pool on the context and refuses a foreign or malformed prefix.
- Migration 042: `application_hosts`, the host → application map in the database (`host` unique across pools, composite foreign key to the application's pool). `tenancy.HostStore` (optional), `Service.AddHost`/`RemoveHost`/`ListApplicationHosts`/`ResolveHost`/`ListHosts`, `NormalizeHost`, Postgres and memory adapters. The table has `pool_isolation` for writes and `host_lookup` (read for every role); `rls.Area.ExtraPolicies` declares it and `validate --multi-pool` accepts only that.
- Multi-pool hardening, phase 2 deploy gates (L0-15, no migration): `identity validate --multi-pool` (the application role through `--dsn`: every protected table of the installed schema areas enabled and forced, the expected `pool_isolation` policy and no other, the role neither owner nor `BYPASSRLS`, all read from the catalog) and `--mapping <file>` with `--platform-dsn` (JSON `{"hosts":[{"host","app_id","code","pool_id"}]}` checked against the `applications` rows). `tenancy.ApplicationPlatformReader`, `Service.GetApplicationPlatform`, `ErrApplicationDeleted`, `ApplicationRef` and `Application.Verify`. `rls.Area`, `rls.Core`, `rls.TableNames` and `rls.Enable(areas...)`/`rls.Disable(areas...)` compose the SQL by schema area; `roles.AuditAppendOnly` takes extra tables.
- Multi-pool hardening, phase 1 (migration 040): `app_id` and `shared` on `refresh_tokens`, `access_tokens`, `one_time_tokens`, `trusted_devices` and `personal_access_tokens` with a composite `(app_id, pool_id)` foreign key; `user_pools.session_scope`, `pat_scope_max` and `allow_shared`; `applications.isolated`; the approval tables `pool_setting_approvals` and `pool_setting_approval_votes`. The stores apply the acceptance rule in SQL and memory (`app_id`, `shared`, the pool's current scope and the application's isolated flag); `Refresh`, one-time tokens, trusted devices, PATs and ceremonies are application-bound. `tenancy.UpdatePoolSettings`, `SetApplicationIsolated`, `SetPoolAllowShared`, `WithRequiredApprovals(n)`, `ApproveSetting`, `RejectSetting`, `ListPendingApprovals` and `WithCredentialRevoker`; `identity.CreatePATWithScope` and `pat.ScopeDenied`; scoped `CeremonyStore` and `PreAuthStore`. The forced sign-in is accepted: a credential without `client_id` is refused. See [the phase-1 change note](docs/changes/2026-10-29-multi-pool-phase-1.md).
- Multi-pool hardening, phase-1 residuals: `identity.NewCredentialRevoker` composes the auth and PAT stores and implements `tenancy.CredentialRevoker`, with `RevokeSharedByPool`/`RevokeUserApplication` on `auth/postgres`, `auth/memory`, `pat/postgres` and `pat/memory` (access tokens, refresh tokens, one-time tokens, trusted devices and PATs; the pool and application filters are in SQL, not RLS-only). `identitytest.NewMultiPool`/`NewMultiPoolPostgres` wire it, and `RunAttackMatrix` gained the end-to-end rows for a one-time token, a trusted device, a pending second factor, an OAuth ceremony and a passkey ceremony moved between applications, plus the narrowing/isolation revocation row. `tenancy.ApprovalApplier` applies a vote, the pool or application change and the decision in one transaction (Postgres locks the request row; memory holds one lock), so two concurrent approvers apply it once and a failure leaves no half state; `ApproveSetting` uses it when available, and the vote's decision is the typed `tenancy.ApprovalDecision` (`VoteApprove`/`VoteReject`). A suspension or narrowing now answers `auth.ErrTokenRevoked`. **Migration 041** extends the Postgres `ott_kind` enum with `magic_link` and `email_code`, so the email sign-in flows store their one-time tokens; the matrix uses a real magic link. See [the residuals note](docs/changes/2026-10-29-multi-pool-phase-1-residuals.md).
- Multi-pool hardening, phase 0 (no migration): `identity.WithMultiPool()` and `Config.MultiPool`, which make `identity.New` refuse a configuration whose auth store or user store does not require a pool or whose issuer does not require an application (`ErrMultiPoolConfig`); `scope.HasApplication`, `scope.RequireApplication`, `scope.ErrNoApplication` and `scope.PoolSettingStrict`; `auth/postgres` and `auth/memory` gained `WithRequiredPool()` (the Postgres store guards every query, including the RLS setting path) and `user/*` report `RequiresPool()`. Access tokens minted while the context carries an application now carry `client_id` (the application id, RFC 9068) next to `aud` (its code), `Claims.ClientID` reads it back, `RequireApplication()` on `jwt.Issuer`/`jwt.KeyedIssuer`/`jwt.Verifier` refuses a missing application, `jwt.Verifier.ValidateAccessForApplication` checks both halves, and a token of another application is `auth.ErrApplicationMismatch`. `IsAccessTokenActive` filters the pool in SQL and in the memory adapter. The membership gate is `auth.EntryChecker` wired through `identity.Deps.Entry` (tenancy.Service.CanEnter satisfies it) and is checked by `IssueTokenPair` (every sign-in flow) and by `Refresh`; a denial is `auth.ErrNotMember` and nothing is issued or revoked. `tenancy.WithMultiPool()` refuses `RepointApplication` (`ErrRepointNotAllowed`), and `DeleteApplication` tombstones the code. `webauthn.Router` implements the context-aware port with one relying party per application. `identity.Classify(err) identity.Kind` is the transport-neutral error table (`identitygin` maps it to HTTP); `identity.ScopeObserver` and `Service.ScopeRefusals()` report scope refusals. `identitytest.NewMultiPool`, `NewMultiPoolPostgres` and `RunAttackMatrix` run the attack matrix over the memory and Postgres adapters (with the RLS setting on and off); `MatrixPhaseOne()` lists the rows phase 1 owns. See [the phase-0 change note](docs/changes/2026-10-29-multi-pool-phase-0.md) and [the guide](docs/guides/multi-pool-operations.md).
- Row-level security by pool, opt-in. `migrations/rls` (`rls.Enable()`, `rls.Disable()`) is optional SQL, not a numbered migration: it turns on a `pool_isolation` policy on 18 pool-scoped tables. `users`, `accounts`, `applications`, `user_pools` and `audit_events` compare their pool column to the transaction-local parameter `app.pool_id`; the others ask their parent (`users`, `applications` or `roles`), whose own policy already narrows the subquery to the current pool. With the parameter unset a policy matches no row and an insert is refused. `WithRowLevelSecurity()` on each Postgres `NewStore` (`user`, `auth`, `pat`, `tenancy`, `serviceaccount`) sets that parameter on every call and transaction (`scope.PoolSetting`, `pgkit` v0.11.0). The application must connect as a role that is not the table owner and has no `BYPASSRLS`; platform jobs and `tenancy` administration (create or move a pool, move an application) use a role that bypasses, proved by `testhelper.PlatformPool` and `TestRowLevelSecurity_PlatformRoleAdministersPools` and documented in `docs/guides/row-level-security.md`, which also names the quiet failures (a retention job under the application role deletes nothing and reports zero). Measured: the policies add ~3 µs per call for the parameter and ~10–20 µs for a child table's parent probe, and, once `users.email` is `text` (migration 032), the lookup by email stays at ~55 µs with the policies on (it was 5.8 ms with `citext`, whose equality is not leakproof); on 2026-10-29 a single-row update went from 41 µs to 88 µs and the `ILIKE` prefix search stayed at ~6 ms either way, because no index serves it; with 16 concurrent clients the throughput holds except on that write (it halves) and on the prefix search (already CPU-bound), since a policy adds work and no lock.
- `migrations/roles`, optional hardening that is not a numbered migration: `roles.AuditAppendOnly(appRole, platformRole)` renders the SQL that leaves the application role able to insert and read `audit_events` but not update, delete or truncate them, and lets the platform role prune. A Postgres test proves the denial under `SET LOCAL ROLE`.
- `scope.HasPool`, `scope.RequirePool` and `scope.ErrNoPool`, and the `WithRequiredPool()` option of `user/postgres.NewStore` and `user/memory.NewStore`: a store so configured returns `scope.ErrNoPool` for a call whose context carries no pool, instead of acting in the default pool. Opt-in; without it nothing changes.
- Remembered devices for the second factor (migration 029): `auth.TrustedDeviceStore` (Postgres and memory), `auth.Service.TrustDevice`/`TrustedDeviceLogin`, the `identity` wrappers and `identitygin`'s `__Host-trusted_device` cookie helpers (HttpOnly, Secure, SameSite=Lax). 30-day TTL; a device is revoked on password change, TOTP disable, sign-out everywhere and erasure. The `identitygin` routes (`GET /trusted-devices`, `DELETE /trusted-devices/:id`), the storetest suite and the end-to-end TOTP test are in.

- `cmd/identity`, a cobra CLI: `migrate up|status|down` (with `--dsn`/`IDENTITY_DSN` and a repeatable `--slice name=dir`), `keys generate jwt|secretbox|pepper`, which prints the key id, the PKCS#8 PEM and the public key (or the 32 random bytes in base64) to stdout and never writes a secret to disk, and `validate`, which checks the DSN, that no migration the binary carries is pending, and that the JWT PEM, the TOTP SecretBox key, the backup-code pepper and the ceremony signing key decode (a seal/open probe for the SecretBox); `--keys-only` runs it without a database. `ensure-admin` is not a command: the bootstrap `EnsureRootAdmin` runs in the deployment's start-up ([ADR 0010](docs/adr/0010-tenant-layer-implementation-decisions.md)).

- `identity.Observer` and `identity.WithObserver`: best-effort telemetry for sign-ins (`LoginObservation` with method, outcome, duration and 2FA), refreshes (`RefreshObservation`: success, rotated, reuse, expired, invalid, failed) and impersonation start/end. Outcomes are typed enums and carry no email, IP or user id. A panicking observer is recovered and logged and never fails the request. The adapter lives in the separate `identityotel` module (`go.opentelemetry.io/otel` API only).
- The second-factor step reports its own outcomes (`LoginTwoFAInvalid`, `LoginTwoFAExpired`) instead of sharing `invalid_credentials` with a wrong password, and the optional `identity.PasswordHashObserver` receives `PasswordHashObservation` (algorithm read from the stored hash, hash or verify, outcome, duration) for every password the hasher touches. `identityotel` maps it to `identity.password_hash.duration`.


- In-memory adapters for the whole auth store surface (`auth/memory`), the user store (`user/memory`), personal access tokens (`pat/memory`) and tenancy (`tenancy/memory`), plus an in-memory `auth.AttemptLimiter`, so a consumer can run identity without Postgres, Valkey or a cache. Each mirrors its Postgres adapter, including the soft-delete, scoping and guarded-write rules.
- Shared conformance suites (`user/storetest`, `auth/storetest`, `pat/storetest`, `tenancy/storetest`) that both the in-memory and the Postgres adapters run, so the double a consumer tests against cannot drift from the store it deploys.
- `identitytest`: `NewTestService` wires the in-memory adapters into a ready-to-use `*identity.Service`, and `CreateUser`/`LoginAs` cover the two shortcuts a consumer's test usually needs, with a recording `Mailer`. Production packages must not import it (`internal/archtest`).
- `accounts` (migration 027): `auth.AccountStore`, with Postgres and in-memory adapters and conformance cases, for the federated identities ADR 0002 describes. Every operation is scoped to the pool on the context.
- `identity.Service.SignInMethods` reports whether a user has a password, how many passkeys are registered and which providers are linked. `identity.Deps.Accounts` wires the optional account store; without it the view covers password and passkeys.
- Access tokens carry the standard `auth_time` claim and a refresh carries the login time forward, so `auth.RequireFresh(claims, maxAge)` can measure session freshness. `identity.Service.DisableTOTPFresh` and `DeleteAccountFresh` authorize with the claims instead of a password and return `auth.ErrStaleSession` beyond `identity.Config.FreshSessionAge` (default 15 minutes, negative disables).
- Key versions for the TOTP `SecretBox`: `auth.KeyedSecretBox`, `totp.NewKeyringSecretBox(current, keys)` and the `enc:v<N>:` stored form, which records the key version. Writes use the current version, reads use the version the prefix names (`enc:v1:` stays readable), `auth.TOTPSealer.Reseal` re-seals a stored secret for lazy rotation, and an unknown or retired version fails closed with `auth.ErrUnknownKeyVersion`.
- Key versions for the WebAuthn ceremony signature: `Config.CeremonySigningKeys` and `Config.CeremonySigningKeyVersion`. A versioned signature names its key, so ceremonies in flight survive a rotation; `Config.CeremonySigningKey` stays the key of unversioned signatures. `Service.Validate` checks the keyring.
- In-process hooks on the use cases, registered as options on `identity.New`: `WithBeforeRegister`/`WithAfterRegister`, `WithBeforeLogin`/`WithAfterLogin`, `WithAfterResetPassword` and `WithBeforeDeleteAccount`/`WithAfterDeleteAccount` (the last pair covers `DeleteAccount`, `DeleteAccountFresh` and `AdminDeleteUser`). A Before hook returns an error to abort the use case before anything changes; an After hook runs once the change is made and cannot fail it. `identitytest.WithOptions` passes options to the test service.
- Per-flow request-rate limits: `identity.WithFlowLimit(flow, limiter)` takes a `ratelimit.Limiter` for `FlowRegister`, `FlowPasswordReset`, `FlowResendVerification` or `FlowEmailChange`. A spent limit makes the use case return a `*identity.RateLimitedError` (`errors.Is` `ErrRateLimited`) before any work; the key is charged before the account lookup, so the limit does not reveal whether an account exists, and a limiter failure lets the request through. Needs a `ratelimit` release with `FailOpen` and `PerWindow`.
- Sign in with external OAuth/OIDC providers, off by default: `identity.WithOAuth(OAuthConfig)` enables `BeginOAuth` and `FinishOAuth`. The state is a server-held, single-use ceremony, a binding token ties the callback to the browser that started it, and the return URL must be a relative path or a trusted origin. A linked account signs in, a provider-verified email links to an active user, a pending user is claimed after its password and sessions are cleared, and an account is created only with `AllowSignUp`, after the `BeforeRegister` hooks. A provider login is a first factor and never skips TOTP. See ADR 0004.
- `auth/oidc`: the OpenID Connect adapter for `auth.OAuthProvider` (discovery, PKCE S256, ID token validation) over `golang.org/x/oauth2` and `go-oidc`, the only package importing them. `auth.OAuthProvider`, `auth.OAuthIdentity`, `auth.ExternalAuthenticator` (`Service.AuthenticateExternal`) and the `ErrOAuth...` errors are the ports.
- `identity.FlowOAuthCallback`, a per-provider cap on code exchanges, and `identitytest.NewOAuthProvider` / `OAuthRoundTrip` for tests.
- Account linking for a signed-in user: `BeginOAuthLink` starts a link (a fresh session is required) and `FinishOAuth` finishes it, signing nobody in (`OAuthOutcome.Link`); `LinkedAccounts` lists what is linked; `UnlinkAccount` removes one with a fresh session. `auth.SignInMethods` gains `Accounts` and `Total()`, and `auth.ErrLastSignInMethod` is returned instead of removing the last way in, from `UnlinkAccount` and from `DeleteWebAuthnCredential` (only for a user with no password and no linked account). `DeleteAccount`, `DeleteAccountFresh` and `AdminDeleteUser` remove the user's linked accounts first. `identitytest.WithoutAccounts` builds a service with no account store.
- Sign in with a magic link or an email code, off by default: `identity.WithEmailSignIn(EmailSignInConfig)` enables `RequestMagicLink`/`FinishMagicLink` and `RequestEmailCode`/`FinishEmailCode`. A request answers the same success for every address and is limited per address by `FlowMagicLink` and `FlowEmailCode`; a finish signs in through `AuthenticateExternal` (a user with TOTP still gets the second-factor step), claims a pending user, and an email code is salted per user and attempt-limited per address. The link and code TTLs, the code length and the attempt cap are all configuration. `auth.OTTMagicLink`, `auth.OTTEmailCode` and `auth.EmailCodeAuthenticator` are the new kinds and capability, `SignInEmailComposer` the optional composer capability (implemented by the default and link composers; `LinkEmailComposer.MagicLinkPath`), `Mailer.LastToken` a test helper.
- `Service.RequestEmailChangeFresh` requires a fresh session to start an email change (`auth.ErrStaleSession` otherwise); `RequestEmailChange` is deprecated. Both mail a notice to the current address when the change is requested and when it is confirmed, through the optional `EmailChangeNoticeComposer` (implemented by the default and link composers; a composer without it sends the default notices). A notice failure goes to `MailErrorHook` and never fails the change. A request now sends the notice before the token mail.
- `auth.Config.RefreshReuseGrace` (off by default) tolerates a refresh token presented again shortly after it was rotated, the usual signature of two tabs refreshing at once: inside the window the second request gets the new `auth.ErrTokenRotated` and nothing is revoked, past it the theft response (`ErrTokenReuse`, every session revoked) applies as before. `MaxSessionAge` now documents both session lifetimes: the absolute one, and the idle one set by the refresh TTL.
- `auth.PasswordPolicy`, an optional extra check on a new password, registered with `identity.WithPasswordPolicy` and applied at `Register`, `ResetPassword`, `ChangePassword`, `CreateUser` and `EnsureAdmin` (not on login; see `WithPasswordRecheck`). `auth/hibp` refuses passwords found in data breaches through the Have I Been Pwned range API (k-anonymity: only a five-character hash prefix is sent; fails open when the API is down unless `FailClosed`), `auth/denylist` refuses the application's own words and fragments. New errors `auth.ErrPasswordBreached` and `auth.ErrPasswordDenied`.
- `user.NewEmail` stores one form of the address: surrounding whitespace trimmed, Unicode composed (NFC) and lower-cased, so the JWT claim, the mails and the API agree with the row. `citext` keeps the existing rows comparable, so there is no migration; provider-specific rewriting of dots or `+tags` is deliberately not done.
- `identity.Service.LegacyDataReport` counts the data an older format still holds, so the readers behind it can be retired with numbers: the password hashes by algorithm, the enabled TOTP secrets outside the `enc:v<N>:` sealing and the backup codes outside the `h3:v<N>:` keyring form (`user.PlaintextTOTPSecretCounter`, `auth.LegacyBackupCodeCounter`, with a report method on each service).
- The email entry points canonicalize the address once, so a padded or differently-cased one still finds the account and receives the mail at the stored form; an email-change request now stores and mails the canonical address instead of the raw input.
- The stored passwords are re-checked in the background: `identity.WithPasswordRecheck` (opt-in, migration 030) runs the configured policies and the identity rules off the request path at most once per interval, marks a weak password (`user.User.MustChangePassword`) and reports it to the client (`auth.UserInfo.MustChangePassword`, `must_change_password` in the `identitygin` sign-in body) so the application asks for a new one; a new password clears the flag and a rehash of the same one does not. `WaitPasswordRechecks` drains the pool at shutdown.
- `auth/argon2id`, an Argon2id `auth.PasswordHasher` (v3 recommends it as the default; bcrypt stays supported for verification and rehash): OWASP parameters by default, PHC-format hashes, `MaxConcurrent` to bound the RAM spent on concurrent hashes, and bcrypt hashes verified and reported by `NeedsRehash` so users move to Argon2id as they sign in. `auth.PasswordLengthLimiter` is the optional hasher capability that lifts the 72-byte password cap (`MaxPasswordBytes` stays the default for a hasher without it). `identitytest.WithHasher` swaps the test service's hasher.
- `Service.SuspendAccountFor` suspends an account with a reason, the actor and an optional end (`user.User.Suspension`), replacing the details of one already suspended; `SuspendAccount` is unchanged. An elapsed suspension ends at the account's next sign-in or refresh, with no job. Migration 028 adds the four nullable `suspended_*` columns to `users`; `user.SuspensionFieldUpdater` and `user.SuspensionManager` are the optional store and accounts capabilities.
- Impersonation: `Service.Impersonate(ctx, actorClaims, targetUserID, reason)` returns an access token for the user whose `act` claim (RFC 8693, `auth.Claims.Actor`) names the administrator, with no refresh token, for a fresh non-impersonated actor and a target that is active, not the actor and not an administrator. `auth.RequireFresh` refuses such claims with `auth.ErrImpersonated`, so every fresh-session action refuses them. `WithBeforeImpersonate`, `WithAfterImpersonate` and `WithAfterEndImpersonation` hook policy and audit; `EndImpersonation` revokes the token. `auth.ImpersonationAuthenticator` is the optional authenticator capability; the JWT issuers write and the issuer and verifier read `act`.
- `auth.Config.ImpersonationTTL` (and `identity.WithImpersonationTTL`): an impersonation token can live less than an access token. Zero (the default) keeps the access lifetime; a larger value is capped to it by the issuer. It is minted through the optional `auth.AccessTokenTTLIssuer` (`IssueAccessFor`, implemented by both `auth/jwt` issuers), so `TokenIssuer` keeps its signature; `New` refuses a configured TTL with an issuer that does not offer the capability (`auth.ErrUnsupported`).
- `identity.WithImpersonationPolicy`: a target policy for impersonation that runs after the built-in checks (not oneself, an active target, not an administrator) and before the `Before` hooks, with the account already loaded. Return an error wrapping `auth.ErrImpersonationDenied` to refuse the target (403) or any other error for an infrastructure failure (500); a refused target mints no token and fires no audit hook.
- `Service.PasswordHashReport`: how many accounts of the pool still hold an Argon2id, a bcrypt or another kind of password hash (the empty hash of a passkey-only account, a malformed one, a future algorithm), for the migration off bcrypt. It needs the store's optional `user.PasswordHashCounter` (both shipped stores implement it) and returns `auth.ErrUnsupported` otherwise.
- `auth.Config.BackupCodePeppers` and `BackupCodePepperVersion`: a versioned keyring for the backup-code HMAC, for rotation. New codes are stored as `h3:v<N>:` with the current version, and a code under any version still in the map keeps validating; `h2:` and the legacy bare SHA-256 stay readable, so no migration is needed. Validation checks every configured version, so a key can be retired once its codes are used or regenerated. `Service.Validate` refuses a version below 1, a short key or a current version missing from the map (`ErrKeyTooShort`/`ErrUnknownKeyVersion`).
- Passkey sign-in with no email: `BeginDiscoverableWebAuthnLogin` / `FinishDiscoverableWebAuthnLogin` offer the browser every passkey it holds and learn the user from the signed user handle. User verification is always required; failures are `ErrWebAuthnVerificationFailed` and an inactive account is told only after the proof. `webauthn.Config.ResidentKey` asks for discoverable credentials at registration; `auth.DiscoverableLoginPort` is the optional adapter capability. `identitytest.Passkey` is a software authenticator for tests.
- Optional feature schemas: `migrate.Slice` (an embedded FS, a name and the slices it runs after) and `migrate.Up(ctx, db, slices...)`, which validates the list, applies the core schema first and then the slices in dependency order, each in its own goose version table (`identity_<name>_schema_version`). `Up(ctx, db)` still applies the core only. A prerequisite that was not passed fails with `migrate.ErrMissingSlice` before anything runs; `ErrSliceInvalid` and `ErrSliceCycle` cover a malformed list. `internal/archtest` now treats every `migrations` package as a leaf and refuses a slice importing the core's. No table moves: the slices that exist today keep their history in `identity_schema_version` (ADR 0001).
- Login step-up challenge, off by default: `identity.WithStepUp(identity.StepUpConfig{Verifier, After})` demands a proof (a CAPTCHA response token, say) once an address has spent `After` wrong passwords **across client IPs** — the gap the per-IP lockout leaves to a distributed attacker. The port is `auth.ChallengeVerifier` (called with `auth.ChallengeProof{Token, Email, IP}`); over the budget, `Login` returns `auth.ErrChallengeRequired` and `Service.LoginWithChallenge` passes the proof the client obtained. A missing or rejected proof is neither verified as a password nor counted as an attempt, and a successful login resets the budget. `Service.Validate` (run by `New`) refuses a positive budget with no verifier (`auth.ErrChallengeConfig`). `identitygin.ErrorProblem` maps the sentinel to 428 Precondition Required.
- Suspension leftovers: `Service.ReactivateExpired` lifts every suspension whose end has passed in one write and returns how many it lifted — the backstop for the accounts nobody signs in to, whose stored status otherwise stayed `suspended` because the login and refresh lookups only settle them when their owner comes back. `Service.ListUsersFiltered` pages accounts by `user.ListFilter{Status, ExpiredSuspensions}`, the latter being exactly the rows the sweep will lift. `WithAfterSuspend` reports each suspension (reason, actor, end and `Replaced`) once the credentials are revoked and the details stored. The sweep needs the store's `user.SuspensionSweeper`, the filter its `user.FilteredLister`; the Postgres and in-memory stores implement both and `storetest` holds them to it, while the root returns `auth.ErrUnsupported` for an Accounts that does not. No schema change.
- Three more values are configurable, with zero or a negative value keeping today's setting: `auth.Config.BackupCodeCount` (the number of backup codes `GenerateTOTPSetup` and `RegenerateBackupCodes` issue; default 10), `identity.Config.MaxUserPageSize` and `identity.Config.MaxUserSearchResults` (the caps of `ListUsers`, `ListUsersFiltered` and `SearchUsersByEmail`; defaults 200 and 20), and `authvalkey.NewPermCacheWithVersionTTL(client, ttl)` (the lifetime of the permission-cache version keys; default `authvalkey.DefaultPermVersionTTL`, 24 h).
## [2.15.0] - 2026-10-23

### Changed

- `GenerateTOTPSetup` derives the authenticator's issuer from the scoped application's name (`scope.ApplicationName`), falling back to `TOTPIssuer` when the context carries none, so a user who belongs to several applications gets a label per application instead of one shared issuer.

## [2.14.0] - 2026-10-23

### Security

- Scope role and permission lookups, updates, deletes and grants by the scoped application: `GetRoleByID`, `UpdateRole`, `DeleteRole`, `AssignRoleToUser`, `RemoveRoleFromUser`, `SetRolePermission`, `RemoveRolePermission` and `ListPermissionsForRole` now reject ids that belong to another application. Adds `OwnsRole`/`OwnsPermission` helpers on `Service` and `GetPermissionByID` on the permission store.

## [2.13.0] - 2026-10-18

### Added

- Migration 026: `expires_at` indexes on `access_tokens`, `refresh_tokens` and `one_time_tokens`, which `PruneTokens`
  needs: on 400k access tokens the closing empty probe drops from 102 ms to 0.7 ms and a batch from 64 ms to 4.4 ms
  (the 2.12.0 note "no new index needed" held only for a large backlog). `CREATE INDEX IF NOT EXISTS`, so a very large
  deployment can pre-build them `CONCURRENTLY`. Plans in `docs/2026-10-18-token-purge-review.md`.

### Security

- `Logout`, `VerifyEmail`, `ResetPassword` and `ConfirmEmailChange` acted on a token or user of another pool when the
  call was scoped to a different one (package `scope`): a caller of one pool holding a refresh token, an access token
  id or a one-time mail token of another pool could revoke that session or spend that token. They now resolve the
  token's owner in the scoped pool and answer a cross-pool token exactly like an unknown one (`Logout` returns nil
  and revokes nothing; `ConsumeOTT`, and so the three mail flows, return `ErrTokenInvalid` and leave the token
  unspent, also for a token that is spent or expired, which would otherwise reveal it exists). A miss spends the
  same lookup a hit does. The access-token id is checked through the new optional `auth.AccessTokenOwnerFinder`
  (implemented by the Postgres `Store`, forwarded by the Valkey `AccessTokenProjector`); a custom access store
  without it keeps the previous unscoped revoke. Single-pool callers never scope a call, so every user is in the
  default pool and nothing changes for them. One edge: a token whose owner the `UserLookup` cannot find (a deleted
  user) now reads as unknown instead of being consumed.

### Fixed

- `JWKSClient` served its cached key set forever once the issuer stopped answering: a failed refresh still stamped the
  fetch time, so `Key` kept falling back to the cache. `JWKSClientConfig.MaxStale` (default 24 hours, negative disables
  the limit) now bounds that: while refreshes fail and the last successful fetch is older than `MaxStale`, `Key`
  reports no key (fail closed). A short outage keeps verifying from the cache, and an unknown kid still triggers a
  rate-limited refresh. Callers that build the config with named fields get the default with no code change.

### Deprecated

- `tenancy.Service.SuspendMembership`, `DeletePool`, `RepointApplication` and `DeleteApplication`: no consumer in the
  workspace calls them (the store port methods behind them stay). `SuspendMembership` is replaced by `SetStatus` on the
  `MembershipWriter` port; the others have no replacement. Removed in the next major.

## [2.12.0] - 2026-10-18

### Added

- `auth.TokenPruner` and `postgres.Store.PruneTokens`: delete the access, refresh and one-time tokens that expired before a
  cutoff, in batches. Nothing removed these rows before, so they grew without bound and slowed `RevokeAll*`, the session
  lists and the pool-wide session queries. A refresh token a live successor still points at is kept: the successor is
  detached in the same statement, so the foreign key holds. Measured on 300,000 refresh tokens: 240,000 expired rows
  removed in 240 batches in about 21 s, 78 ms per batch of 1,000, no new index needed. Run it from a retention job; nothing
  calls it for you.

## [2.11.0] - 2026-10-18

### Added

- `auth.AttemptGate`: an optional limiter extension whose `BeginAttempt` counts a password attempt and applies the
  lockout in one atomic step. The Postgres and Valkey throttles implement it.

### Fixed

- Password lockout was not atomic: `Authenticate` checked the lockout, verified the hash, and only then recorded the
  failure, so parallel guesses all passed the check before the first failure was counted and more than the configured
  number reached the hasher. With an `AttemptGate` on the limiter the attempt is counted before the hash is verified,
  as the second-factor path already was; exactly the configured number of attempts are allowed per window. A limiter
  without a gate keeps the old check, verify, record sequence.

### Changed

- `FindByIDs` compares the key as a uuid, so the primary key index serves it, and `ListUsers` has an index in its own
  order (migration 025).

## [2.10.3] - 2026-10-18

### Fixed

- The auth side's user lookup found a user by id in any pool, so while acting for one application a refresh token
  (and a pre-auth token, a backup code or a passkey ceremony) of another application's user was still honoured:
  `Refresh` minted a pair whose audience was the caller's. `FindByID` now acts in the scoped pool and answers
  `auth.ErrNotFound` for a user of another pool. A user with no pool counts as the default pool, which is also what an
  unscoped call acts in, so a single-application consumer is unchanged.
- `KeyedIssuer.ValidateAccess` ignored the scoped application: a token minted for one application validated while
  acting for another. When the context carries an application, the token's audience must be that application's code,
  the audience `IssueAccess` writes. With no scope the configured audience applies, as before.

## [2.10.2] - 2026-10-17

### Fixed

- `Logout` with an empty `accessTokenID` returned an error from the access-token store (an empty string is not a
  UUID) before it revoked the refresh token, so a session whose access token had expired could not be signed out.
  An empty id now skips the access-token revoke and still revokes the refresh token.

## [2.10.1] - 2026-10-17

### Fixed

- `Service.GenerateTOTP` stored the plain secret even when a `SecretBox` was configured. It now stores
  `TOTPSetup.SealedSecret`, the value the type documents as the one to persist (it equals `Secret` without a
  box). The caller still receives the plain secret for the QR code. Rows already stored in plain text keep
  verifying; seal them with `TOTPSealer` (v2.10.0).

## [2.10.0] - 2026-10-17

### Added

- `auth.TOTPSealer` (`NewTOTPSealer(box)`, `Seal`, `Open`) and `auth.IsSealedTOTPSecret`: seal and open stored TOTP
  secrets with a `SecretBox` without a `Service`, for tools that import or re-encrypt them. `Seal` leaves an empty or
  already sealed value unchanged. `Service.SealTOTPSecret` and the Service's own verification now use it, so the stored form
  is one definition.

## [2.9.0] - 2026-10-17

### Added

- `auth.PoolSessionStore` (optional refresh-token-store capability) and `auth.PoolSessionManager`, implemented
  by `auth.Service`: list (keyset pages, newest first) and count a pool's active sessions with the user's id and
  email, revoke one session of the pool, and revoke all of them together with the access tokens of the users
  who had one. The root `Service` exposes `ListPoolSessions`, `CountPoolSessions`, `RevokePoolSession` and
  `RevokePoolSessions`. The Postgres store implements it; other stores make the methods return
  `auth.ErrUnsupported`, so existing stores keep working unchanged.

## [2.8.0] - 2026-10-17

### Added

- `tenancy.MembershipLister` (optional repository capability) with `Service.ListMemberships` (keyset pages
  by user id) and `Service.CountMemberships`; the Postgres store implements it.
- `tenancy.PoolRenamer` and `Service.RenamePool`: change a pool's name; its code stays.
- `tenancy.ApplicationEditor` and `Service.UpdateApplication`: change an application's name and
  description; its code (the token audience) stays.
- `tenancy.ErrNotSupported`: returned by these methods over a repository that does not implement the
  capability, so existing repositories keep working unchanged.

## [2.7.3] - 2026-10-16

### Removed

- `Service.SetPassword`. A password change goes through a reset token
  (`RequestPasswordReset` then `ResetPassword`); a direct set is not part
  of the API. Nothing consumed v2.7.2.

## [2.7.2] - 2026-10-16

### Added

- `Service.SetPassword`: replace a user's password without the current one
  (an administrator's action). It enforces the password policy and ends
  every session and personal access token of the user.

## [2.7.1] - 2026-10-16

### Added

- `auth.ErrUnavailable`: a backing store or dependency could not be
  reached, so a verifier answers retry (5xx) rather than a credential
  failure (401).

## [2.7.0] - 2026-10-16

### Added

- `auth.Claims.IssuedAt` (the JWT `iat`), so a verifier can enforce a
  per-user invalidation epoch.
- `auth.RevocationChecker` (`IsTokenRevoked`, `InvalidBefore`) and
  `auth.Claims.RevokedByEpoch` — the read side of access-token revocation
  for stateless verifiers.
- `auth/valkey`: `Revocation` (the `revoked:jti:` deny-list and the
  `revoked:user:<id>:invalid_before` epoch, read and write) and
  `AccessTokenProjector`, which wraps an `AccessTokenStore` so
  `Logout`/`LogoutAll` also write the projection. Identity stays the only
  writer.

### Changed

- `auth.Result.User` is now populated on the two-factor branch too, so a
  caller can authorize the account before the second factor is
  presented. The pre-auth step still issues no credentials.

### Removed

- The unused `auth.ErrPrefix*` constants (exported, never referenced).
  Error strings keep the `"auth: <verb> <object>: %w"` shape.

## [2.6.0] - 2026-10-16

### Added

- `auth.ContextWebAuthnPort`: an optional extension of `WebAuthnPort` whose
  begin and finish methods receive the request context, so a service hosting
  several relying parties (one RP ID and origin set per application) can pick
  the relying party from the scope on the context. An adapter without it keeps
  the context-free methods.

## [2.5.0] - 2026-10-16

Additive.

### Added

- `ContextEmailComposer`: an optional extension of `EmailComposer` whose methods
  receive the request context, so a service hosting several applications can
  point the verification, reset and email-change links at the scoped
  application's frontend. A composer without it keeps the context-free methods.
- `auth/memory`: in-process `PreAuth`, `Ceremonies` and `PermCache` (with the
  epoch and invalidate-all extensions) for a single replica, tests and local
  development. Use `auth/valkey` when more than one replica serves requests.

## [2.4.0] - 2026-10-16

Additive: with no scope on the context every call acts in the default pool and
the default application, exactly as before.

### Added

- `scope`: the pool and application a call acts within, carried on the context
  (`WithPool`, `WithApplication`, `Pool`, `ApplicationID`, `ApplicationCode`).
- User store, pool-scoped: `FindByEmail`, `Save`, `ListUsers`, `CountUsers` and
  `SearchByEmail` act in the scoped pool, so the same email can exist in two
  pools and a login resolves within one.
- Role and permission stores, application-scoped: role and permission lookups,
  listings and creation, and a user's roles and permissions, act in the scoped
  application, so authority held in one application grants nothing in another.
- `KeyedIssuer.IssueAccess` uses the scoped application's code as the token
  audience, so a token minted while serving one application is valid for it only.
- The permission cache key carries the scoped application (the default
  application keeps the bare user id, so existing entries are unchanged).

### Changed

- The sqlc queries behind the user and auth stores take `pool_id` / `app_id`
  parameters (internal; the store ports are unchanged).

## [2.3.0] - 2026-10-15

### Added

- `auth/jwt`: `Verifier.ValidateAccessFor(ctx, raw, audience)` checks a token against the
  audience of the request being served rather than a fixed one, for services that host
  several applications (a token minted for one cannot act for another).

## [2.2.1] - 2026-10-15

### Fixed

- Regenerate the sqlc models of the other slices after migration 024 (generated-code
  drift only; no behavior change).

## [2.2.0] - 2026-10-15

Additive.

### Added

- `serviceaccount` slice (`serviceaccount`, `serviceaccount/postgres`): non-human callers
  that authenticate with a client id and secret (OAuth2 `client_credentials`). The secret is
  shown once and only its SHA-256 digest is stored; `Authenticate` answers every failure
  (unknown id, wrong secret, revoked) with `ErrInvalidCredentials` and compares digests in
  constant time. `Create`, `Authenticate`, `RotateSecret`, `Revoke`, `List`.
- `auth/jwt`: `KeyedIssuer.IssueServiceAccess` mints a token for a service account whose
  audience is the application it was requested for, with the `sa:` subject prefix
  (`ServiceSubjectPrefix`) so a verifier can tell it from a user.
- Migration 024: `service_accounts`.

## [2.1.0] - 2026-10-15

Additive: no existing API changed. Migrations 021-023 backfill every existing row into a
default pool and a default application, and the new columns have defaults, so existing
inserts and unqualified lookups keep their behavior.

### Added

- `auth/jwt`: asymmetric (Ed25519 / EdDSA) access tokens with a `kid` header.
  - `GenerateKey`, `ParsePrivateKeyPEM`, `KeyID` (RFC 7638 thumbprint), `SigningKey`,
    `PublicKey`.
  - `KeyedIssuer` (`NewKeyedIssuer`): signs only EdDSA; `Retired` keys keep verifying and
    stay in the JWKS across a rotation; `LegacySecret` makes it still *verify* pre-cutover
    HS256 tokens (never sign them).
  - `Verifier` (`NewVerifier`): public keys only, no signing method, so a service that
    holds one cannot mint; rejects HS256 and `none`; enforces `iss`/`aud`.
  - `JWKS` / `NewJWKS` / `ParseJWKS` and `JWKSClient` (cached fetch, rate-limited refresh on
    an unknown `kid`, falls back to the cache on an outage).
- `tenancy` slice (`tenancy`, `tenancy/postgres`): user pools, applications and application
  memberships, with `Service.CanEnter` (pool match plus an active membership for
  invite-only applications) and an explicit `RepointApplication` that drops memberships.
- `user.User.PoolID`.

### Changed

- Migration 021: `user_pools`, `users.pool_id` (default pool, `NOT NULL`); email is unique
  per pool instead of globally.
- Migration 022: `applications` (each selects exactly one pool, `require_membership`,
  `is_system`) and `app_memberships`.
- Migration 023: `roles.app_id` and `permissions.app_id`; role and permission codes are
  unique per application instead of globally.
- Unqualified lookups (`FindUserByEmail`, `GetRoleByCode`, `GetPermissionByCode`,
  `ListPermissions`) resolve within the default pool / application. Consumers with one
  application see no change.

### Notes

- Cutover from HS256: deploy the library first, switch issuers to `KeyedIssuer` with
  `LegacySecret` set, move verifier-only services to `Verifier` + `JWKSClient`, then drop
  `LegacySecret`. Refresh tokens are opaque and unaffected, so sessions survive.
- Not yet pool-aware: login and registration still resolve email in the default pool.
  Threading the pool through those flows is the next increment.

## [2.0.0] - 2026-10-14

### Breaking (v2)

The module path is `github.com/ralvarezdev/identity/v2`; every import gains `/v2`. Nothing
else about behavior, schema or the wire changed.

| v1 | v2 |
|---|---|
| `github.com/ralvarezdev/identity/app`, `app.New`, `*app.App`, `app.Config`, `app.Deps` | `github.com/ralvarezdev/identity/v2` (package `identity`), `identity.New`, `*identity.Service`, `identity.Config`, `identity.Deps` |
| `auth.HashToken`, `pat.HashToken` | `tokenhash.Sum` (`.../v2/tokenhash`) |
| `auth/cache/valkey` | `auth/valkey` |
| `user.UserService` | `user.Accounts` (the concrete `*user.Service` keeps its name) |
| `user.UserStore`, `UserRecordWriter`, `UserRecordReader`, `UserRecordQuery` | `user.Store`, `RecordWriter`, `RecordReader`, `RecordQuery` |
| `user.UserGetter`, `UserBrowser`, `UserQueries`, `UserProfileWriter`, `UserVerifier`, `UserStatusManager`, `UserMutations`, `UserTOTPManager`, `UserSecurityCredentials`, `UserStatus` | `user.Getter`, `Browser`, `Queries`, `ProfileWriter`, `Verifier`, `StatusManager`, `Mutations`, `TOTPManager`, `SecurityCredentials`, `Status` |
| `auth.AuthResult` | `auth.Result` |
| `internal/acl` (not importable) | unexported adapter in the root package |

### Added

- `internal/archtest`: import-direction gate for the module.

### Changed

- `auth/service.go` and `auth/ext.go` are split by concern (no API change).

## [1.12.5] - 2026-10-13

- No functional changes.

## [1.12.4] - 2026-10-13

### Changed

- Require pgkit v0.7.4.

## [1.12.3] - 2026-10-13

### Changed

- Require pgkit v0.7.2 and ratelimit v0.5.2.

## [1.12.2] - 2026-10-13

### Changed

- `cmd/gen` orders migration files with `slices.Sort`.

## [1.12.1] - 2026-10-13

### Changed

- Use the standard library `uuid` package (Go 1.27) in place of
  `github.com/google/uuid`. No API change; the dependency is now only
  indirect, through `auth/webauthn`.

## [1.12.0] - 2026-10-11

### Added

- `auth/postgres.Throttle`: an `auth.AttemptLimiter` (plus `AttemptCounter` and
  `AttemptIncrementer`) on a new `auth_attempts` table (migration 019), for
  deployments that have Postgres but no Valkey. It has the Valkey throttle's
  semantics: a fixed window from the first failure, a lockout at the threshold,
  a reset on success. Keys are stored as SHA-256 hashes and the window uses the
  database clock, so the counters survive a restart and are shared by replicas.
  `Prune` drops windows that ran out.
- An audit trail. `auth.AuditEvent`, `AuditOutcome`, `AuditRecorder`,
  `AuditReader` and `AuditFilter`, implemented by `*auth/postgres.Store`
  (`RecordAudit`, `ListAudit` newest first with a keyset cursor, `PruneAudit`)
  on a new `audit_events` table (migration 020). `actor_id` and `target_id` are
  plain text, not foreign keys, so a deleted account keeps its history.

## [1.11.0] - 2026-10-01

### Fixed

- `app.EnableTOTP` now claims its confirmation code. It validated with
  `ValidateTOTPCode`, which takes no `ctx` and no `userID` and so cannot claim
  anything, leaving the enable step replayable: the same code could enable TOTP
  twice within one time step. It now calls `VerifyTOTPCode`, which the login
  second factor already used. `auth.TOTPVerifier` had documented this method as
  the one to use for the enable step; it was never wired up.

### Changed

- `auth.TOTPManager` gains `VerifyTOTPCode(ctx, userID, secret, code)`, so an
  implementation can no longer satisfy `Authenticator` while leaving a
  code-consuming step unprotected. Implementations outside this module must add
  the method; `*auth.Service` already has it.

## [1.10.0] - 2026-09-30

Note: `auth.Config`, `auth.Service` and `app.Config` are no longer comparable with
`==` (they gained slice and interface fields), and `Config` fields were
reordered, so unkeyed `Config{...}` literals must become keyed.

### Added

- `auth`: backup codes are generated at 16 characters (80 bits) over an
  unambiguous 32-character alphabet, shown as `xxxx-xxxx-xxxx-xxxx`
  (`Config.BackupCodeLength`, `DefaultBackupCodeLength`, `MinBackupCodeLength`,
  `MaxBackupCodeLength`). Existing 8-character codes keep validating.
- `auth.Config.BackupCodePepper` and `MinSecretKeyBytes`: optional keyed
  (HMAC-SHA256, `h2:` prefix) backup-code hashing; validation falls back to the
  legacy SHA-256. No migration.
- `auth.Config.RequireCeremonyStore`, `ErrCeremonyStoreRequired` and
  `Service.Validate`; `auth.Config.CeremonySigningKey`, `ErrCeremonyTampered`,
  and `ExpiresAt`/`Signature` on `RegistrationCeremony` and `LoginCeremony`
  (HMAC-signed caller-held ceremonies).
- `Service.FinishWebAuthnRegistrationFor`, `FinishWebAuthnLoginFor`,
  `ErrCeremonyUserMismatch`, and the `WebAuthnEnrollerFor` /
  `WebAuthnAuthenticatorFor` interfaces; `app.App` mirrors the two methods.
- `ErrKeyTooShort`; `app.Config.AuthExtensions` (wires `auth.Extensions`);
  `NewFromDeps` runs `Service.Validate`.

### Changed

- `RegenerateBackupCodes` and `GenerateTOTPSetup` now generate codes
  themselves (new format) instead of calling `TOTPPort.GenerateBackupCodes`,
  which remains on the port for compatibility but is no longer used.
- The "WebAuthn without a CeremonyStore" warning now recommends a store or a
  signing key.

### Deprecated

- `Service.FinishWebAuthnRegistration` and `FinishWebAuthnLogin` (and the
  `app.App` equivalents): use the `...For` variants.
- The unsigned caller-held WebAuthn ceremony mode (no `CeremonyStore`, no
  `CeremonySigningKey`) still works but is deprecated.

### Security

- Backup codes were about 41 bits and stored as unsalted SHA-256, brute-forceable
  offline from a leaked table across all users; new codes are 80 bits and can
  be peppered.
- Caller-held WebAuthn ceremonies could be tampered with (for example
  downgrading `UserVerification`); they can now be signed or required to live
  in a store.
- A leaked ceremony ID could complete a registration into another account;
  the `...For` finishers bind the ceremony to the authenticated user.

## [1.9.0] - 2026-09-30

### Added

- `auth`: `PermCacheEpoch` (valkey implements it), `AttemptIncrementer`
  (`valkey.Throttle.IncrementAttempts`), `OTTRevoker` and
  `Service.RevokeOTTs`; `auth/postgres.Store.RevokeOTTsByUser` and
  `CountUsersWithRole` (active holders only; `app.RoleMemberCounter` uses it).
- Migration 018 drops the duplicate `refresh_tokens_rotated_from_idx` created by
  017 (013 already indexes `rotated_from_id`). Run it through `migrate.Up`.

- `app.Config.AsyncMailQueue` (default `DefaultAsyncMailQueue` = 64),
  `app.ErrMailQueueFull`, `app.Config.Logger`.
- `app.ErrAdminPasswordMismatch`, `app.ErrAdminAccountInactive`.
- `app.LinkEmailComposer.TokenInFragment`, `LinkEmailComposer.Validate` and
  `app.ErrInvalidBaseURL`; `NewFromDeps` validates a composer that has a
  `Validate() error` method.
- `user.DeleteFieldUpdater` (optional store capability) and
  `user/postgres.Store.SetDeleted` (new sqlc query `SetUserDeleted`).
- `ProtectLastAdmin` also covers `SuspendAccount`, `DeleteAccount` and
  `AdminDeleteUser` (last active admin).
- Earlier unused one-time tokens are invalidated (best-effort, through an
  optional `RevokeOTTs` on the authenticator) on password change, reset request
  and reset, email-change request and confirm, resend-verification and
  verify-email.

### Changed

- `EnsureAdmin` on an existing account now proves ownership before repairing:
  when the account is verified and already holds the admin role it returns nil
  without checking the password (a suspended holder is left suspended); when a
  repair is needed (pending account, admin role missing or unassigned) the
  password must match, else `ErrAdminPasswordMismatch` (or
  `ErrAdminAccountInactive` for a suspended account) and nothing changes.
  Previously any existing account was verified and made admin.
- `user.User.Delete` / `Service.Delete` are now legal from `pending`, so
  unverified accounts can be deleted and erased.
- `Service.Delete` uses a targeted `SetDeleted` write (`WHERE deleted_at IS NULL`)
  when the store supports it instead of rewriting the whole row.
- Async mail: a full queue no longer blocks the caller; `AsyncMailWorkers` only
  bounds concurrency, `AsyncMailQueue` bounds waiting jobs.
- `auth/jwt.New` is deprecated in favour of `NewChecked`; the `Leeway` doc no
  longer claims `iat` is checked.

### Fixed

- Security: a TOTP code padded with whitespace (`" 123456"`) no longer
  bypasses the replay guard; codes are trimmed and must be six ASCII digits.
- Security: login throttle keys are namespaced (`login:<lowercased, trimmed
  email>`) so `Authenticate` cannot reach the `2fa:` counters and case variants
  share one budget. Outstanding lockouts reset once at upgrade.
- Security: 2FA attempts are counted atomically before validating, so a
  parallel burst can no longer exceed `MaxTwoFAAttempts`.
- Security: a permission set read before an invalidation is no longer cached
  after it (needs a `PermCacheEpoch` cache; the valkey one is).
- `CompleteTwoFA` rejects disabled or unverified accounts; WebAuthn sign counts
  only move forward (a zero count never overwrites a non-zero one); WebAuthn
  ceremony state now expires server-side; the unknown-email dummy hash is
  retried after a failed derivation.
- Security: `EnsureAdmin` no longer lets an attacker who pre-registered the
  admin address obtain a verified admin account.
- Security: async mail saturation was a timing oracle (known addresses blocked
  on a full pool, unknown ones did not); the caller now always gets nil.
- A panic in the composer, mailer or `MailErrorHook` of an async mail job no
  longer crashes the process.
- `SuspendAccount`, `DeleteAccount` and `AdminDeleteUser` revoke credentials
  before writing the status, so a failed revocation can be retried;
  `SuspendAccount` of a suspended account is idempotent.
- Security: stale password-reset, email-change and verification links survive
  password changes, resets and new requests no more.

### Known limitations

- Without a `CeremonyStore`, WebAuthn ceremonies are caller-held, unsigned and
  replayable, and the client can downgrade `UserVerification`; configure the
  store. `Finish*` does not take the authenticated user id.
- Backup codes are about 41 bits and stored as unsalted SHA-256;
  `RegenerateBackupCodes` and disabling TOTP need the caller to enforce fresh
  re-authentication. `LogoutOthers` is not atomic with a concurrent refresh.
- Access tokens are not bound to sessions (valid until expiry plus leeway) and
  `ValidateAccess` does not check user status.
- `Register` and `Login` reveal account existence by design.
- An email-change token confirms whichever address is pending.

## [1.8.0] - 2026-09-30

### Added

- Sign-in hardening in `auth` (all opt-in unless noted):
  - `Config.MaxTwoFAAttempts` (default 5) limits `CompleteTwoFA` attempts per
    user and deletes the pre-auth token when exceeded; optional
    `TOTPReplayGuard` (`valkey.NewTOTPReplay`) rejects a replayed TOTP code;
    `Service.VerifyTOTPCode` applies it when enabling TOTP.
  - `PermCacheInvalidator` and `Service.InvalidateAllPermCache` (epoch-based in
    the valkey cache) for role and permission edits; best-effort.
  - `Config.MaxSessionAge` and migration 017 (`session_started_at`) cap a
    rotating session's lifetime; `RefreshToken` gains `SessionStartedAt` and
    `Rotated`.
  - `CeremonyStore` (`valkey.NewCeremonies`, GETDEL) makes WebAuthn ceremonies
    single-use; `webauthn.Config.RequireUserVerification`; clone warnings fail
    with `ErrWebAuthnCloneDetected`; `Config.MaxCredentialsPerUser`.
  - `SecretBox` (`totp.NewSecretBox`, AES-GCM) seals TOTP secrets at rest
    (`enc:v1:` prefix; legacy plaintext still reads);
    `Service.RegenerateBackupCodes` regenerates codes without disabling TOTP;
    backup codes are normalised on validation (stored hashes stay valid).
  - `auth.Extensions` / `Service.WithExtensions` wire the optional ports.
  - `DefaultPreAuthTTL` (5m), `DefaultPermCacheTTL` (1m),
    `DefaultPasswordMinLen` (12), `MaxPasswordBytes` (72), `ErrPasswordTooLong`.
  - Migration 017: `refresh_tokens.session_started_at` and an index on
    `rotated_from_id`. Run it through `migrate.Up`.

- `app.NewFromDeps(app.Deps)`: named-field constructor that returns
  `app.ErrMissingDependency` (naming the field) instead of panicking on first
  use. New `app.AuthStore` groups the eight auth store ports; one
  `*auth/postgres.Store` satisfies it. `app.New` is unchanged.
- `app.Config.ProtectLastAdmin` (default off): `DeleteRole` and
  `RemoveRoleFromUser` refuse with `app.ErrLastAdmin` to leave the admin role
  without a member. Optional `app.RoleMemberCounter` on the `UserRoleStore`
  makes the check a single query; without it the active users are scanned.
- `app.Config.AsyncMail`, `MailErrorHook`, `AsyncMailTimeout`,
  `AsyncMailWorkers` and `App.WaitMail`: send password-reset and
  resend-verification mail from a bounded background job, removing the
  account-existence timing difference. Off by default.
- `app.Config.PATMaxTTL` and `app.ErrPATTTLExceeded` (wraps
  `pat.ErrInvalidExpiry`): cap personal access token lifetime at creation. Zero
  keeps tokens unlimited.
- `user.FieldUpdater`: optional store capability of targeted single-field
  writes (password hash, name, status compare-and-set, TOTP, pending email).
  `user/postgres.Store` implements it with dedicated queries; `user.Service`
  uses it automatically and falls back to read-modify-write otherwise. New
  `user.ErrStateConflict`, `user.ErrNoPendingEmail` and `user.PasswordSwapper`.
- `auth/jwt.NewChecked(jwt.Config)`: requires a signing secret of at least 32
  bytes (`jwt.ErrWeakSecret`) and can set `iss`, `aud`, `nbf` and a clock-skew
  leeway. `jwt.New` is unchanged.
- `app.DefaultVerifyPath`, `DefaultResetPath`, `DefaultEmailChangePath`:
  `LinkEmailComposer` falls back to them when a path is empty instead of
  producing `BaseURL?token=`.
- Tests for registration, email verification, password reset, email change,
  TOTP, `EnsureAdmin`, RBAC, the user state machine and JWT validation.

### Changed

- **Behaviour changes to note when upgrading:**
  - `PasswordMinLen: 0` now enforces 12 (it used to disable the check); use a
    negative value to disable it. Zero-value `PreAuthTTL` and `PermCacheTTL`
    now default instead of producing `EX 0`.
  - `BeginWebAuthnLogin` returns `ErrInvalidCredentials` for unknown, inactive
    and credential-less accounts (no more `ErrUserInactive` /
    `ErrCredentialNotFound`), to stop account enumeration.
  - `Authenticate` checks the password before the disabled/unverified state
    and verifies a dummy hash for unknown emails, so errors and timing no
    longer reveal account state.
  - `Refresh` and `FinishWebAuthnLogin` reject disabled, unverified and deleted
    users. `UserLookup` must return `ErrNotFound` for a missing user.
  - `app.App` and `app.Config` are no longer comparable (`Config` gained a
    func field).
- `EnsureAdmin` on an existing account now still creates the admin role if
  missing, assigns it when not held, and verifies a still-pending account. It
  also invalidates the user's permission cache when it assigns the role.
- `LinkEmailComposer` builds links with `net/url` (token query-escaped) and
  HTML-escapes the HTML body instead of using `%q`.
- Login password rehash uses a compare-and-swap write and first re-verifies the
  password against the current hash, so it can no longer overwrite a concurrent
  password change, suspension or TOTP change.
- `AdminDeleteUser` revokes personal access tokens as well as sessions.
- `RequestEmailChange` validates the new address before recording it.

### Fixed

- A refresh token revoked by logout or session revocation no longer revokes
  every session; only reuse of a token that has a rotated child does
  (`ErrTokenReuse`). `Refresh` maps only `ErrNotFound` to `ErrTokenInvalid`, so
  a store outage no longer signs users out. `CompleteTwoFA` no longer reports a
  backup-code store error as `ErrTOTPInvalid`.
- The login throttle uses a fixed window (EXPIRE armed only on the first
  failure), so an attacker can no longer extend a lockout indefinitely.
- `user.User.Activate` only accepts a pending user and `Reactivate` only a
  suspended one. Previously a verification token could lift a suspension
  (`MarkVerified` on a suspended account succeeded) and `Reactivate` could
  activate a pending account.
- `auth/jwt` now pins parsing to HS256 (HS384/HS512 tokens signed with the same
  secret are rejected) and requires an `exp` claim. Tokens issued by this
  package are unaffected.
- `ConfirmEmailChange` with no pending change now returns the sentinel
  `user.ErrNoPendingEmail` (same message).
- README: `email` is a published module and no longer needs a `go.work`.

### Known limitations

- Earlier unused email-change tokens are not invalidated when a new one is
  issued; `auth.OTTStore` has no revoke-by-user operation yet.

## [1.7.2] - 2026-09-30

### Changed

- Require Go 1.27.1 and golangci-lint 2.14.0.

## [1.7.1] - 2026-09-30

### Changed

- Use pgkit v0.6.0 (`pgerr`, `RunInTx`, nullable helpers) in the Postgres
  stores.
- Make the golangci-lint configuration valid against the v2 schema.

## [1.7.0] - 2026-09-30

### Added

- `ListSessions` and `ChangePassword` take the caller's raw refresh token;
  `ChangePassword` keeps that session alive through the optional
  `auth.OtherSessionTerminator`.
- `auth.HashToken` is exported.
- Passwords are re-hashed on login when the hasher reports a stale hash.
- Migration 016 adds `refresh_tokens.last_used_at` for the session last-used
  time. Consumers must run it through `migrate.Up`.

### Changed

- `SaveBackupCodes` replaces earlier codes; `MarkOTTUsed` and
  `MarkBackupCodeUsed` report lost races (`ErrTokenUsed`,
  `ErrBackupCodeInvalid`).
- Unique violations are mapped in the user store's `Update`.
- Bump pgkit to v0.5.0; fix the JWT doc and README quick start.

### Removed

- The unused go-redis `auth/cache` package.

## [1.6.4] - 2026-09-29

### Changed

- Use ratelimit/valkeytest for the Valkey test container

## [1.6.3] - 2026-09-29

### Changed

- Build on pgkit for migrations, test containers and pgtype helpers

## [1.6.2] - 2026-09-29

### Changed

- Require grpc v1.83.2

## [1.6.1] - 2026-09-29

### Changed

- Require grpc v1.83.1 and moby/go-archive v0.3.0

## [1.6.0] - 2026-09-29

### Added

- `pat`: Revoke PATs wherever sessions end and throttle last-used writes

## [1.5.0] - 2026-09-28

### Added

- `pat`: Add personal access token slice

## [1.4.5] - 2026-07-06

### Changed

- Re-tag of 0.5.0; no repository changes.

## [1.4.4] - 2026-07-04

- No functional changes.

## [0.7.0] - 2026-07-13

### Changed

- Resolve soft-delete unique conflicts, index dangling foreign keys and move
  `list_users` to cursor pagination.
- Drop the remaining redundant composite indexes across the RBAC schemas.
- Enforce foreign-key integrity and add check constraints, dropping the redundant
  B-tree indexes.

## [0.6.0] - 2026-07-09

### Changed

- Trimmed the store interfaces and upgraded the dependencies.

## [0.5.1] - 2026-07-06

- No functional changes.

## [0.5.0] - 2026-07-06

### Fixed

- `identity`: Repair enum database migration and transition testing environment to
  Taskfile

## [0.4.0] - 2026-07-04

### Added

- The WebAuthn domain slice and its Postgres schema.

## [0.3.0] - 2026-06-27

### Added

- Configurable transactional email composers, admin management abstractions and
  programmatic RBAC seeding.

### Changed

- Type-safe role codes, aligned sqlc enum overrides and centralized PostgreSQL
  error constants.

## [0.2.0] - 2026-06-20

### Added

- A programmatic embedded Goose migration engine with its own version tracking,
  so each consumer runs the schema without the CLI.

## [0.1.0] - 2026-06-19

### Added

- The foundational identity module: users, credentials, sessions and pools, with
  Postgres and Redis adapters.
- Native PostgreSQL enums for database status and type fields.

### Changed

- Database access moved to pgx/v5 and sqlc; Goose is the single schema source and
  all 35 queries use `sqlc.arg` named parameters.
- Caching moved to Valkey, and the multi-store interfaces were de-conflicted and
  documented.
- Magic numbers and hardcoded strings became package constants.

[Unreleased]: https://github.com/ralvarezdev/identity/compare/v2.13.0...HEAD
[0.1.0]: https://github.com/ralvarezdev/identity/releases/tag/v0.1.0
[0.2.0]: https://github.com/ralvarezdev/identity/compare/v0.1.0...v0.2.0
[0.3.0]: https://github.com/ralvarezdev/identity/compare/v0.2.0...v0.3.0
[0.4.0]: https://github.com/ralvarezdev/identity/compare/v0.3.0...v0.4.0
[0.5.0]: https://github.com/ralvarezdev/identity/compare/v0.4.0...v0.5.0
[0.5.1]: https://github.com/ralvarezdev/identity/compare/v0.5.0...v0.5.1
[0.6.0]: https://github.com/ralvarezdev/identity/compare/v0.5.1...v0.6.0
[0.7.0]: https://github.com/ralvarezdev/identity/compare/v0.6.0...v0.7.0
[1.4.4]: https://github.com/ralvarezdev/identity/compare/v0.7.0...v1.4.4
[1.4.5]: https://github.com/ralvarezdev/identity/compare/v1.4.4...v1.4.5
[1.5.0]: https://github.com/ralvarezdev/identity/compare/v1.4.5...v1.5.0
[1.6.0]: https://github.com/ralvarezdev/identity/compare/v1.5.0...v1.6.0
[1.6.1]: https://github.com/ralvarezdev/identity/compare/v1.6.0...v1.6.1
[1.6.2]: https://github.com/ralvarezdev/identity/compare/v1.6.1...v1.6.2
[1.6.3]: https://github.com/ralvarezdev/identity/compare/v1.6.2...v1.6.3
[1.6.4]: https://github.com/ralvarezdev/identity/compare/v1.6.3...v1.6.4
[1.7.0]: https://github.com/ralvarezdev/identity/compare/v1.6.4...v1.7.0
[1.7.1]: https://github.com/ralvarezdev/identity/compare/v1.7.0...v1.7.1
[1.7.2]: https://github.com/ralvarezdev/identity/compare/v1.7.1...v1.7.2
[1.8.0]: https://github.com/ralvarezdev/identity/compare/v1.7.2...v1.8.0
[1.9.0]: https://github.com/ralvarezdev/identity/compare/v1.8.0...v1.9.0
[1.10.0]: https://github.com/ralvarezdev/identity/compare/v1.9.0...v1.10.0
[1.11.0]: https://github.com/ralvarezdev/identity/compare/v1.10.0...v1.11.0
[1.12.0]: https://github.com/ralvarezdev/identity/compare/v1.11.0...v1.12.0
[1.12.1]: https://github.com/ralvarezdev/identity/compare/v1.12.0...v1.12.1
[1.12.2]: https://github.com/ralvarezdev/identity/compare/v1.12.1...v1.12.2
[1.12.3]: https://github.com/ralvarezdev/identity/compare/v1.12.2...v1.12.3
[1.12.4]: https://github.com/ralvarezdev/identity/compare/v1.12.3...v1.12.4
[1.12.5]: https://github.com/ralvarezdev/identity/compare/v1.12.4...v1.12.5
[2.0.0]: https://github.com/ralvarezdev/identity/compare/v1.12.5...v2.0.0
[2.1.0]: https://github.com/ralvarezdev/identity/compare/v2.0.0...v2.1.0
[2.2.0]: https://github.com/ralvarezdev/identity/compare/v2.1.0...v2.2.0
[2.2.1]: https://github.com/ralvarezdev/identity/compare/v2.2.0...v2.2.1
[2.3.0]: https://github.com/ralvarezdev/identity/compare/v2.2.1...v2.3.0
[2.4.0]: https://github.com/ralvarezdev/identity/compare/v2.3.0...v2.4.0
[2.5.0]: https://github.com/ralvarezdev/identity/compare/v2.4.0...v2.5.0
[2.6.0]: https://github.com/ralvarezdev/identity/compare/v2.5.0...v2.6.0
[2.7.0]: https://github.com/ralvarezdev/identity/compare/v2.6.0...v2.7.0
[2.7.1]: https://github.com/ralvarezdev/identity/compare/v2.7.0...v2.7.1
[2.7.2]: https://github.com/ralvarezdev/identity/compare/v2.7.1...v2.7.2
[2.7.3]: https://github.com/ralvarezdev/identity/compare/v2.7.2...v2.7.3
[2.8.0]: https://github.com/ralvarezdev/identity/compare/v2.7.3...v2.8.0
[2.9.0]: https://github.com/ralvarezdev/identity/compare/v2.8.0...v2.9.0
[2.10.0]: https://github.com/ralvarezdev/identity/compare/v2.9.0...v2.10.0
[2.10.1]: https://github.com/ralvarezdev/identity/compare/v2.10.0...v2.10.1
[2.10.2]: https://github.com/ralvarezdev/identity/compare/v2.10.1...v2.10.2
[2.10.3]: https://github.com/ralvarezdev/identity/compare/v2.10.2...v2.10.3
[2.11.0]: https://github.com/ralvarezdev/identity/compare/v2.10.3...v2.11.0
[2.12.0]: https://github.com/ralvarezdev/identity/compare/v2.11.0...v2.12.0
[2.13.0]: https://github.com/ralvarezdev/identity/compare/v2.12.0...v2.13.0
