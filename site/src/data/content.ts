export interface RouteMeta {
  path: string;
  label: string;
  title: string;
  description: string;
  inHeader: boolean;
}

export const ROUTES: RouteMeta[] = [
  {
    path: '/',
    label: 'Home',
    title: 'identity | go.ralva.dev/identity/v3',
    description:
      'A reusable Go module owning one bounded context: accounts, sessions, TOTP, WebAuthn passkeys, RBAC, Postgres FORCE RLS isolation, and OAuth 2.1 for MCP.',
    inHeader: false,
  },
  {
    path: '/concepts',
    label: 'Concepts',
    title: 'Concepts | identity',
    description:
      'Architectural boundaries of go.ralva.dev/identity/v3: vertical slices, hexagonal ports and adapters, scope with Postgres RLS, and multi-tenant pools.',
    inHeader: true,
  },
  {
    path: '/quickstart',
    label: 'Quickstart',
    title: 'Quickstart | identity',
    description:
      'Integrate go.ralva.dev/identity/v3 into a Go service: install, run goose migrations, wire identity.Deps, add hardening options, and test with zero database.',
    inHeader: true,
  },
  {
    path: '/guides',
    label: 'Guides',
    title: 'Guides | identity',
    description:
      'Operational runbooks and architectural guides from docs/guides/: crypto rotation, multi-pool RLS, post-quantum risk, privilege models, WebAuthn, and v3 upgrades.',
    inHeader: true,
  },
  {
    path: '/adapters',
    label: 'Adapters',
    title: 'Adapters | identity',
    description:
      'Complete catalog of storage, crypto, HTTP, telemetry, client, and testing adapters shipped with go.ralva.dev/identity/v3.',
    inHeader: true,
  },
  {
    path: '/cli',
    label: 'CLI',
    title: 'CLI | identity',
    description:
      'Operator Cobra CLI reference for go.ralva.dev/identity/v3: migrate, keys, crypto, validate, service-accounts, and audit.',
    inHeader: true,
  },
  {
    path: '/security',
    label: 'Security',
    title: 'Security & Crypto Posture | identity',
    description:
      'Post-quantum crypto agility (ADR 0012 and ADR 0013), JWT and session hygiene, Argon2id, HIBP, Postgres FORCE RLS, and shrinking-exception import gates.',
    inHeader: true,
  },
  {
    path: '/api',
    label: 'API',
    title: 'API Reference | identity',
    description:
      'Root package symbols, Deps fields, functional options, Service methods, and verified subpackage import paths for go.ralva.dev/identity/v3.',
    inHeader: true,
  },
  {
    path: '/changelog',
    label: 'Changelog',
    title: 'Changelog | identity',
    description: 'Release history and additive-only SemVer policy for go.ralva.dev/identity/v3.',
    inHeader: false,
  },
];

export interface ArchNode {
  id: string;
  label: string;
  summary: string;
}

export const ARCH_ADAPTERS: ArchNode[] = [
  {
    id: 'auth/postgres',
    label: 'auth/postgres',
    summary:
      "Single *Store satisfies all eight auth store ports with transaction-local set_config('app.pool_id', ..., true).",
  },
  {
    id: 'auth/valkey',
    label: 'auth/valkey',
    summary: 'Implements PermCache, PreAuth state, and per-email + client-IP login throttling over Valkey.',
  },
  {
    id: 'auth/jwt',
    label: 'auth/jwt',
    summary: 'HS256 Issuer, EdDSA KeyedIssuer with JWKS, and verify-only Verifier and JWKSClient.',
  },
  {
    id: 'auth/argon2id',
    label: 'auth/argon2id',
    summary:
      'Default v3 password hasher (19 MiB, 2 passes, 1 lane) that also verifies legacy bcrypt hashes for transparent rehash.',
  },
  {
    id: 'auth/webauthn',
    label: 'auth/webauthn',
    summary: 'Passkey registration and discoverable login ceremonies backed by optional server-held CeremonyStore.',
  },
  {
    id: 'gin',
    label: 'gin',
    summary:
      'Companion module go.ralva.dev/identity/gin with CSRF, trusted proxies, passkey routes, and split-cookie helpers.',
  },
  {
    id: 'otel',
    label: 'otel',
    summary: 'Companion OpenTelemetry observer adapter emitting typed, PII-free outcomes.',
  },
];

export const ARCH_CORE: ArchNode[] = [
  {
    id: 'package identity',
    label: 'identity',
    summary:
      'Sequences cross-slice use cases (Register, Login, ResetPassword, CreatePAT, Impersonate) via identity.New(Deps).',
  },
  {
    id: 'user',
    label: 'user',
    summary: 'User entity, normalized email value object, and lifecycle (pending, active, suspended, deleted).',
  },
  {
    id: 'auth',
    label: 'auth',
    summary: 'Sessions, tokens, TOTP/2FA, RBAC, and all driven ports. Imports no driver or crypto library.',
  },
  {
    id: 'org',
    label: 'org',
    summary: 'Tenants above pools, applications, host map, quotas, platform audit, and invite-only memberships.',
  },
  {
    id: 'oauth',
    label: 'oauth',
    summary:
      'MCP-facing OAuth 2.1 authorization server: PKCE S256, CIMD, RFC 8707 resource binding, rotating refresh tokens.',
  },
  {
    id: 'pat',
    label: 'pat',
    summary: 'Long-lived Bearer credentials resolving to the same auth.Claims as a browser cookie session.',
  },
  {
    id: 'serviceaccount',
    label: 'serviceaccount',
    summary: 'Machine credentials for app backends with client ID/secret, prefix, rotation, and revocation.',
  },
];

export const ARCH_LEAVES: ArchNode[] = [
  {
    id: 'tokenhash',
    label: 'tokenhash',
    summary: 'Single source of truth for persisted bearer secret digests (tokenhash.Sum).',
  },
  {
    id: 'scope',
    label: 'scope',
    summary: 'Carries pool, tenant, and application IDs on context for row-level security policies.',
  },
  {
    id: 'migrate',
    label: 'migrate',
    summary: 'Runs core goose migrations plus opt-in slice migrations in dependency order.',
  },
];

export interface SliceInfo {
  name: string;
  tag: string;
  accent?: boolean;
  wide?: boolean;
  summary: string;
  adapters: string[];
}

export const SLICES: SliceInfo[] = [
  {
    name: 'auth',
    tag: 'Core',
    accent: true,
    wide: true,
    summary:
      'Token lifecycle, sessions, TOTP/2FA, WebAuthn passkeys, RBAC, password policy, login lockout, step-up challenges, and impersonation with RFC 8693 act claims.',
    adapters: [
      'postgres',
      'memory',
      'valkey',
      'jwt',
      'argon2id',
      'password',
      'totp',
      'webauthn',
      'oidc',
      'hibp',
      'denylist',
    ],
  },
  {
    name: 'oauth',
    tag: 'OAuth 2.1',
    wide: true,
    summary:
      'MCP-facing authorization server with PKCE S256, pre-registered clients and CIMD, RFC 8707 resource binding, rotating refresh-token families, RFC 7009 revocation, and grant/consent management.',
    adapters: ['postgres', 'memory', 'cimd', 'audit', 'migrations'],
  },
  {
    name: 'org',
    tag: 'Multi-tenant',
    summary:
      'Tenants above pools, applications (OIDC clients and audiences), host map, quotas, platform audit, pool suspension, and invite-only memberships.',
    adapters: ['postgres', 'memory', 'storetest'],
  },
  {
    name: 'user',
    tag: 'Core',
    summary:
      'User entity, normalized email value object, account lifecycle (pending, active, suspended, deleted), and timed suspensions.',
    adapters: ['postgres', 'memory', 'storetest'],
  },
  {
    name: 'pat',
    tag: 'Optional',
    summary:
      'Long-lived Bearer credentials with custom prefixes and max-TTL enforcement, resolving to the same auth.Claims as a session cookie.',
    adapters: ['postgres', 'memory', 'storetest'],
  },
  {
    name: 'serviceaccount',
    tag: 'Machine',
    summary:
      'Backend machine credentials with client ID/secret issuance, key rotation, prefix migration, and instant revocation.',
    adapters: ['postgres', 'memory', 'storetest'],
  },
  {
    name: 'scope',
    tag: 'Leaf',
    summary:
      'Carries pool, tenant, and application IDs on Go context.Context, feeding Postgres row-level security policies automatically.',
    adapters: ['context', 'app.pool_id', 'app.tenant_id'],
  },
  {
    name: 'migrate',
    tag: 'Leaf',
    summary:
      'Embedded goose migrations for the core schema plus opt-in slices, each in its own version table. Fails early with ErrMissingSlice.',
    adapters: ['core', 'Slice', 'Status', 'tokenhash'],
  },
];

export interface GuideItem {
  id: string;
  title: string;
  badge: string;
  warn?: boolean;
  accent?: boolean;
  categories: string[];
  summary: string;
  file: string;
}

export const GUIDES: GuideItem[] = [
  {
    id: 'crypto-rotation',
    title: 'Crypto rotation and migration',
    badge: 'Runbook',
    accent: true,
    categories: ['security'],
    summary:
      'Rotate keys or switch algorithms without rejecting live credentials: upgrade readers first, writers second, keep keys in files (never flags or .env), and run database reseal jobs with a BYPASSRLS role and PGPASSFILE.',
    file: 'docs/guides/crypto-rotation-and-migration.md',
  },
  {
    id: 'multi-pool',
    title: 'Multi-pool operations',
    badge: 'Operations',
    categories: ['postgres'],
    summary:
      'Enable multi-pool mode so un-scoped calls fail fast instead of silently targeting the default pool. Covers edge host-to-application resolution, pool-bound credentials, and pool suspension.',
    file: 'docs/guides/multi-pool-operations.md',
  },
  {
    id: 'post-quantum',
    title: 'Post-quantum and AI cryptography risk',
    badge: 'Advisory',
    warn: true,
    categories: ['security'],
    summary:
      'Tracks classical vs post-quantum hardness assumptions (factoring/ECC vs lattices/hashes/codes), NIST IR 8547 timelines, and how algorithm agility protects consumers as standards evolve.',
    file: 'docs/guides/post-quantum-and-ai-cryptography-risk.md',
  },
  {
    id: 'privilege-model',
    title: 'Privilege model',
    badge: 'Security',
    categories: ['postgres', 'security'],
    summary:
      'Maps root (seeded protected tenant/pool/app), system (system:tenant:* permissions), platform (BYPASSRLS Postgres role), and owner (schema DDL role bound by FORCE RLS).',
    file: 'docs/guides/privilege-model.md',
  },
  {
    id: 'rls',
    title: 'Operating with row-level security',
    badge: 'Postgres',
    categories: ['postgres'],
    summary:
      "Two-role setup, rls.Enable() with FORCE ROW LEVEL SECURITY, transaction-local set_config('app.pool_id', ..., true), composite foreign keys, append-only audit grants, and diagnosing silent zero-row prunes.",
    file: 'docs/guides/row-level-security.md',
  },
  {
    id: 'sessions-tokens',
    title: 'Sessions, tokens and hybrid encryption',
    badge: 'ADR 0013',
    accent: true,
    categories: ['security', 'auth'],
    summary:
      'Compares server-side sessions, signed JWTs, and post-quantum cookie transport. Documents RFC 6265bis 4,096 B limits, Chromium 159 tests, and splitting ML-DSA-65 access tokens across name and name.1.',
    file: 'docs/guides/sessions-tokens-and-hybrid-encryption.md',
  },
  {
    id: 'upgrading',
    title: 'Upgrading consumers to v3',
    badge: 'Migration',
    categories: ['auth'],
    summary:
      'Checklist for moving consumers from v2.x to go.ralva.dev/identity/v3: vanity path migration, options constructor, removed deprecated APIs, Argon2id migration tracking via PasswordHashReport, and trusted devices.',
    file: 'docs/guides/upgrading-consumers.md',
  },
  {
    id: 'webauthn',
    title: 'WebAuthn passkeys',
    badge: 'Guide',
    categories: ['auth'],
    summary:
      'Framework-agnostic browser and backend guide to passkeys: why WebAuthn never exposes raw biometrics, configuring RPID/RPOrigins, discoverable login with ResidentKeyPreferred, and server-held ceremony stores.',
    file: 'docs/guides/webauthn-passkeys.md',
  },
];

export interface AdapterItem {
  name: string;
  badge: string;
  accent?: boolean;
  categories: string[];
  summary: string;
}

export const ADAPTERS: AdapterItem[] = [
  {
    name: 'auth/postgres',
    badge: 'Storage',
    categories: ['storage'],
    summary:
      'sqlc + pgx v5 store. One *Store satisfies all eight auth store ports, plus optional WithRowLevelSecurity() and NewThrottle.',
  },
  {
    name: 'user/postgres',
    badge: 'Storage',
    categories: ['storage'],
    summary: 'Postgres user repository with lower-cased email triggers, timed suspension fields, and RLS pool scoping.',
  },
  {
    name: 'org/postgres',
    badge: 'Storage',
    categories: ['storage'],
    summary: 'Tenants, pools, applications, host map, quotas, and invite-only memberships with platform-role triggers.',
  },
  {
    name: 'pat/postgres',
    badge: 'Storage',
    categories: ['storage'],
    summary: 'Persists hashed Personal Access Tokens bound to pool and application scope.',
  },
  {
    name: 'serviceaccount/postgres',
    badge: 'Storage',
    categories: ['storage'],
    summary: 'Machine credentials store supporting rotation, prefix migration, and revocation.',
  },
  {
    name: 'oauth/postgres',
    badge: 'Storage',
    categories: ['storage'],
    summary:
      'OAuth 2.1 authorization codes, clients, refresh-token families, grants, device metadata, and remembered consents.',
  },
  {
    name: 'auth/valkey',
    badge: 'Cache',
    categories: ['storage'],
    summary: 'Implements PermCache (with versioned epoch keys), PreAuthStore, and per-email + IP login throttling.',
  },
  {
    name: '*/memory',
    badge: 'In-memory',
    categories: ['storage', 'testing'],
    summary:
      'Thread-safe in-memory stores for auth, user, org, pat, serviceaccount, and oauth — verified by storetest.',
  },
  {
    name: 'auth/jwt',
    badge: 'Crypto home',
    accent: true,
    categories: ['crypto'],
    summary:
      'HS256 NewChecked issuer (>= 32 B secret), EdDSA KeyedIssuer with JWKS, verify-only Verifier, JWKSClient, and IsCompactJWT.',
  },
  {
    name: 'auth/argon2id',
    badge: 'Crypto home',
    accent: true,
    categories: ['crypto'],
    summary:
      'Recommended v3 default hasher (19 MiB, 2 passes, 1 lane, PHC format, bounded concurrency). Verifies and flags bcrypt hashes for rehash.',
  },
  {
    name: 'auth/password',
    badge: 'Crypto home',
    accent: true,
    categories: ['crypto'],
    summary: 'Bcrypt password hasher kept for compatibility and existing hash verification.',
  },
  {
    name: 'auth/totp',
    badge: 'Crypto home',
    accent: true,
    categories: ['crypto'],
    summary: 'RFC 6238 TOTP generator/verifier plus NewKeyringSecretBox (enc:v<N>: key-versioned sealing).',
  },
  {
    name: 'auth/webauthn',
    badge: 'Crypto home',
    accent: true,
    categories: ['crypto'],
    summary: 'Passkey registration, MFA, and discoverable login ceremonies with optional server-held CeremonyStore.',
  },
  {
    name: 'auth/hibp',
    badge: 'Crypto home',
    accent: true,
    categories: ['crypto'],
    summary:
      'Have I Been Pwned k-anonymity range check sending only a 5-character SHA-1 prefix; configurable fail-closed mode.',
  },
  {
    name: 'auth/denylist',
    badge: 'Policy',
    categories: ['crypto'],
    summary: 'Rejects custom forbidden words and fragments inside new passwords.',
  },
  {
    name: 'auth/oidc',
    badge: 'Federation',
    categories: ['crypto'],
    summary: 'External OIDC relying-party provider adapter (e.g., Google) used with identity.WithOAuth.',
  },
  {
    name: 'oauth/cimd',
    badge: 'MCP',
    categories: ['crypto'],
    summary: 'Client ID Metadata Document resolver for dynamic MCP OAuth 2.1 clients.',
  },
  {
    name: 'gin',
    badge: 'Module',
    accent: true,
    categories: ['companion'],
    summary:
      'go.ralva.dev/identity/gin — cookie auth, CSRF, trusted proxies, passkey/trusted-device routes, impersonation guard, and ML-DSA split cookies.',
  },
  {
    name: 'otel',
    badge: 'Module',
    accent: true,
    categories: ['companion'],
    summary:
      'go.ralva.dev/identity/otel — OpenTelemetry observer adapter for typed login, refresh, and impersonation telemetry.',
  },
  {
    name: 'client',
    badge: 'Remote',
    categories: ['companion'],
    summary: 'Remote HTTP client for services calling an identity deployment over the network.',
  },
  {
    name: 'mirror',
    badge: 'Validation',
    categories: ['companion'],
    summary: 'Local/remote hybrid token validator. v3.15.0 adds WithApplication and WithOAuthAccessValidator options.',
  },
  {
    name: 'identitytest',
    badge: 'Test only',
    categories: ['testing'],
    summary:
      'In-memory helpers (NewTestService, CreateUser, LoginAs, Passkey, OAuthRoundTrip). Blocked from prod imports by archtest.',
  },
  {
    name: 'contracts (fakeidentity)',
    badge: 'Moved',
    categories: ['testing'],
    summary:
      'In-process HTTP/Connect fake of the identity service (formerly identitytest/fakeidentity and fakehttp; moved to go.ralva.dev/contracts in 6f2f404).',
  },
  {
    name: '*/storetest',
    badge: 'Conformance',
    categories: ['testing'],
    summary:
      'Shared test suites executed against both Postgres and in-memory adapters for user, auth, pat, org, and serviceaccount.',
  },
];

export interface CliItem {
  id: string;
  label: string;
  cmd: string;
  output: string;
  note: string;
}

export const CLI_ITEMS: CliItem[] = [
  {
    id: 'migrate',
    label: 'migrate',
    cmd: 'identity migrate status --dsn $IDENTITY_DSN',
    output:
      'core    table=identity_schema_version\norg     table=identity_org_schema_version\noauth   table=identity_oauth_schema_version',
    note: 'Applies core first, then opt-in slices in dependency order. Missing prerequisites return ErrMissingSlice before any SQL runs.',
  },
  {
    id: 'keys',
    label: 'keys',
    cmd: 'identity keys generate secretbox',
    output: 'Generated 32-byte key written with mode 0600.\nTargets supported: jwt | secretbox | pepper',
    note: 'Keys are written to files rather than pasted into flags, .env files, or tickets.',
  },
  {
    id: 'crypto',
    label: 'crypto',
    cmd: 'identity crypto preflight --dsn $IDENTITY_DSN',
    output:
      'Checking keyring versions, reseal readiness, and reader compatibility...\ncrypto status | crypto reseal | crypto rotate init|publish|activate',
    note: 'Upgrade readers before writers and run database operations with a BYPASSRLS platform role.',
  },
  {
    id: 'validate',
    label: 'validate',
    cmd: 'identity validate --multi-pool --dsn $APP_DSN',
    output:
      'Verifying app role lacks BYPASSRLS and table ownership...\nChecking FORCE ROW LEVEL SECURITY on tenant tables...\nOK — isolation checks passed.',
    note: 'Catches quiet RLS misconfigurations before production traffic hits the database.',
  },
  {
    id: 'service-accounts',
    label: 'service-accounts',
    cmd: 'identity service-accounts prefix --dsn $IDENTITY_DSN',
    output: 'Inspects or updates stored service account client prefixes.',
    note: 'Part of the machine-credential lifecycle in the serviceaccount slice.',
  },
  {
    id: 'audit',
    label: 'audit',
    cmd: 'identity audit --dsn $PLATFORM_DSN',
    output: 'Reads append-only audit events across the configured scope.',
    note: 'Pair with migrations/roles AuditAppendOnly so the app role cannot alter or delete history.',
  },
];
