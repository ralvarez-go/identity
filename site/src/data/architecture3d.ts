/**
 * Typed graph and flow definitions powering the interactive Three.js architecture
 * explorer (and its SVG fallback when WebGL is unavailable or JS is disabled).
 */

export type SceneMode = 'domains' | 'adapters' | 'integrations' | 'flows';
export type FlowId = 'login-2fa' | 'refresh-reuse' | 'host-rls';

export type NodeKind = 'core' | 'slice' | 'leaf' | 'adapter' | 'integration' | 'db' | 'policy';

export interface SceneNode {
  id: string;
  label: string;
  shortLabel: string;
  kind: NodeKind;
  layer: string;
  summary: string;
  pos: readonly [number, number, number];
  scale?: number;
}

export interface SceneEdge {
  from: string;
  to: string;
  label?: string;
  tone?: 'accent' | 'muted' | 'warn';
  bidirectional?: boolean;
}

export interface FlowStep {
  nodeId: string;
  edgeFrom?: string;
  title: string;
  detail: string;
  tone?: 'accent' | 'warn';
}

export interface FlowSpec {
  id: FlowId;
  label: string;
  caption: string;
  steps: FlowStep[];
}

export interface SceneGraph {
  id: SceneMode;
  title: string;
  subtitle: string;
  nodes: SceneNode[];
  edges: SceneEdge[];
  cameraPos: readonly [number, number, number];
  target: readonly [number, number, number];
}

function ringPos(radius: number, y: number, index: number, total: number, offsetRad = 0): [number, number, number] {
  const angle = (index / total) * Math.PI * 2 + offsetRad;
  return [Number((Math.cos(angle) * radius).toFixed(3)), y, Number((Math.sin(angle) * radius).toFixed(3))];
}

// 1. Domains — hexagonal core + vertical slices + leaves + Postgres RLS base
const DOMAIN_NODES: SceneNode[] = [
  {
    id: 'identity',
    label: 'package identity',
    shortLabel: 'identity',
    kind: 'core',
    layer: 'Rank 2 · Root orchestrator',
    summary:
      'Sequences cross-slice use cases (Register, Login, ResetPassword, CreatePAT, Impersonate) via identity.New(Deps). Imports zero concrete adapters.',
    pos: [0, 0.75, 0],
    scale: 1.25,
  },
  {
    id: 'auth',
    label: 'auth',
    shortLabel: 'auth',
    kind: 'slice',
    layer: 'Rank 1 · Vertical slice',
    summary:
      'Sessions, tokens, TOTP/2FA, WebAuthn passkeys, RBAC, password policy, lockout, step-up challenges, and impersonation ports.',
    pos: ringPos(3.0, 0.2, 0, 6, -Math.PI / 2),
  },
  {
    id: 'user',
    label: 'user',
    shortLabel: 'user',
    kind: 'slice',
    layer: 'Rank 1 · Vertical slice',
    summary:
      'User entity, normalized email value object, account lifecycle (pending, active, suspended, deleted), and timed suspensions.',
    pos: ringPos(3.0, 0.2, 1, 6, -Math.PI / 2),
  },
  {
    id: 'org',
    label: 'org',
    shortLabel: 'org',
    kind: 'slice',
    layer: 'Rank 1 · Vertical slice',
    summary:
      'Tenants above pools (ADR 0009), applications, host map, quotas, platform audit, and invite-only memberships.',
    pos: ringPos(3.0, 0.2, 2, 6, -Math.PI / 2),
  },
  {
    id: 'oauth',
    label: 'oauth',
    shortLabel: 'oauth',
    kind: 'slice',
    layer: 'Rank 1 · Vertical slice',
    summary:
      'MCP-facing OAuth 2.1 authorization server: PKCE S256, CIMD, RFC 8707 resource binding, rotating refresh tokens.',
    pos: ringPos(3.0, 0.2, 3, 6, -Math.PI / 2),
  },
  {
    id: 'pat',
    label: 'pat',
    shortLabel: 'pat',
    kind: 'slice',
    layer: 'Rank 1 · Vertical slice',
    summary:
      'Personal Access Tokens with custom prefixes and max-TTL, resolving to the same auth.Claims as a browser session.',
    pos: ringPos(3.0, 0.2, 4, 6, -Math.PI / 2),
  },
  {
    id: 'serviceaccount',
    label: 'serviceaccount',
    shortLabel: 'sa',
    kind: 'slice',
    layer: 'Rank 1 · Vertical slice',
    summary:
      'Machine credentials for app backends: client ID/secret issuance, key rotation, prefix migration, and revocation.',
    pos: ringPos(3.0, 0.2, 5, 6, -Math.PI / 2),
  },
  {
    id: 'tokenhash',
    label: 'tokenhash',
    shortLabel: 'tokenhash',
    kind: 'leaf',
    layer: 'Rank 0 · Leaf',
    summary:
      'Single source of truth for persisted bearer secret digests (tokenhash.Sum). Zero slice or driver imports.',
    pos: ringPos(1.9, -1.35, 0, 3, -Math.PI / 2),
  },
  {
    id: 'scope',
    label: 'scope',
    shortLabel: 'scope',
    kind: 'leaf',
    layer: 'Rank 0 · Leaf',
    summary:
      'Carries pool, tenant, and application IDs on context.Context, feeding Postgres FORCE RLS policies automatically.',
    pos: ringPos(1.9, -1.35, 1, 3, -Math.PI / 2),
  },
  {
    id: 'migrate',
    label: 'migrate',
    shortLabel: 'migrate',
    kind: 'leaf',
    layer: 'Rank 0 · Leaf',
    summary:
      'Embedded goose migrations for core plus opt-in slices with separate version tables and ErrMissingSlice checks.',
    pos: ringPos(1.9, -1.35, 2, 3, -Math.PI / 2),
  },
  {
    id: 'postgres-rls',
    label: 'Postgres FORCE RLS',
    shortLabel: 'RLS',
    kind: 'db',
    layer: 'Database boundary',
    summary:
      'Transaction-local set_config(app.pool_id, ..., true) isolates pooled queries. Platform jobs use a separate BYPASSRLS role.',
    pos: [0, -2.5, 0],
    scale: 1.4,
  },
];

const DOMAIN_EDGES: SceneEdge[] = [
  { from: 'identity', to: 'auth', tone: 'accent' },
  { from: 'identity', to: 'user', tone: 'accent' },
  { from: 'identity', to: 'org', tone: 'accent' },
  { from: 'identity', to: 'oauth', tone: 'accent' },
  { from: 'identity', to: 'pat', tone: 'accent' },
  { from: 'identity', to: 'serviceaccount', tone: 'accent' },
  { from: 'auth', to: 'tokenhash', tone: 'muted' },
  { from: 'pat', to: 'tokenhash', tone: 'muted' },
  { from: 'serviceaccount', to: 'tokenhash', tone: 'muted' },
  { from: 'org', to: 'scope', tone: 'muted' },
  { from: 'oauth', to: 'scope', tone: 'muted' },
  { from: 'user', to: 'scope', tone: 'muted' },
  { from: 'auth', to: 'migrate', tone: 'muted' },
  { from: 'org', to: 'migrate', tone: 'muted' },
  { from: 'oauth', to: 'migrate', tone: 'muted' },
  { from: 'scope', to: 'postgres-rls', tone: 'warn' },
  { from: 'migrate', to: 'postgres-rls', tone: 'warn' },
];

// 2. Adapters — hexagonal port rings wired strictly inward to vertical slices
const ADAPTER_SLICES: SceneNode[] = [
  {
    id: 'auth',
    label: 'auth ports',
    shortLabel: 'auth',
    kind: 'core',
    layer: 'Domain ports',
    summary:
      'AuthStore (8 ports), TokenIssuer, PermCache, PreAuthStore, CeremonyStore, AttemptLimiter, PasswordHasher, TOTPPort, WebAuthnPort.',
    pos: [0, 0.35, 0],
    scale: 1.18,
  },
  {
    id: 'user',
    label: 'user.Store',
    shortLabel: 'user',
    kind: 'slice',
    layer: 'Domain port',
    summary: 'Implemented identically by user/postgres and user/memory (both verified by user/storetest).',
    pos: ringPos(2.35, 0.15, 0, 5, -Math.PI / 2),
  },
  {
    id: 'org',
    label: 'org.Repository',
    shortLabel: 'org',
    kind: 'slice',
    layer: 'Domain port',
    summary: 'Tenants, pools, applications, host map, quotas, and invite-only memberships.',
    pos: ringPos(2.35, 0.15, 1, 5, -Math.PI / 2),
  },
  {
    id: 'oauth',
    label: 'oauth ports',
    shortLabel: 'oauth',
    kind: 'slice',
    layer: 'Domain port',
    summary: 'Authorization codes, clients, CIMD metadata, rotating refresh families, grants, and consents.',
    pos: ringPos(2.35, 0.15, 2, 5, -Math.PI / 2),
  },
  {
    id: 'pat',
    label: 'pat.Repository',
    shortLabel: 'pat',
    kind: 'slice',
    layer: 'Domain port',
    summary: 'Hashed Personal Access Token persistence bound to pool and application scope.',
    pos: ringPos(2.35, 0.15, 3, 5, -Math.PI / 2),
  },
  {
    id: 'serviceaccount',
    label: 'sa.Repository',
    shortLabel: 'sa',
    kind: 'slice',
    layer: 'Domain port',
    summary: 'Machine credential store supporting key rotation, prefix migration, and revocation.',
    pos: ringPos(2.35, 0.15, 4, 5, -Math.PI / 2),
  },
];

const ADAPTER_RING: SceneNode[] = [
  {
    id: 'auth/postgres',
    label: 'auth/postgres',
    shortLabel: 'auth/pg',
    kind: 'db',
    layer: 'Storage adapter',
    summary: 'sqlc + pgx v5 store satisfying all 8 auth store ports with transaction-local app.pool_id RLS.',
    pos: ringPos(4.55, 0.9, 0, 12, -Math.PI / 2),
  },
  {
    id: 'auth/valkey',
    label: 'auth/valkey',
    shortLabel: 'valkey',
    kind: 'adapter',
    layer: 'Cache adapter',
    summary: 'PermCache (versioned epoch keys), PreAuthStore, CeremonyStore, TOTPReplayGuard, and IP+email Throttle.',
    pos: ringPos(4.55, 0.45, 1, 12, -Math.PI / 2),
  },
  {
    id: 'auth/jwt',
    label: 'auth/jwt',
    shortLabel: 'jwt',
    kind: 'policy',
    layer: 'Crypto home',
    summary: 'HS256 Issuer, EdDSA & ML-DSA-65 KeyedIssuer with JWKS, verify-only Verifier, and JWKSClient.',
    pos: ringPos(4.55, 0.85, 2, 12, -Math.PI / 2),
  },
  {
    id: 'auth/argon2id',
    label: 'auth/argon2id',
    shortLabel: 'argon2id',
    kind: 'policy',
    layer: 'Crypto home',
    summary: 'Default v3 password hasher (19 MiB, 2 passes, 1 lane). Verifies legacy bcrypt for transparent rehash.',
    pos: ringPos(4.55, 0.25, 3, 12, -Math.PI / 2),
  },
  {
    id: 'auth/totp',
    label: 'auth/totp',
    shortLabel: 'totp',
    kind: 'policy',
    layer: 'Crypto home',
    summary: 'RFC 6238 TOTP generator/verifier plus keyring-versioned SecretBox (enc:v<N>:).',
    pos: ringPos(4.55, 0.85, 4, 12, -Math.PI / 2),
  },
  {
    id: 'auth/webauthn',
    label: 'auth/webauthn',
    shortLabel: 'webauthn',
    kind: 'policy',
    layer: 'Crypto home',
    summary: 'Passkey registration, MFA, and discoverable login ceremonies with optional server-held CeremonyStore.',
    pos: ringPos(4.55, 0.3, 5, 12, -Math.PI / 2),
  },
  {
    id: 'auth/hibp',
    label: 'auth/hibp',
    shortLabel: 'hibp',
    kind: 'policy',
    layer: 'Crypto home',
    summary: 'k-anonymity breach range check sending only a 5-character SHA-1 prefix; optional fail-closed mode.',
    pos: ringPos(4.55, 0.8, 6, 12, -Math.PI / 2),
  },
  {
    id: 'auth/oidc',
    label: 'auth/oidc',
    shortLabel: 'oidc',
    kind: 'adapter',
    layer: 'Federation adapter',
    summary: 'External OIDC relying-party provider adapter used with identity.WithOAuth.',
    pos: ringPos(4.55, 0.25, 7, 12, -Math.PI / 2),
  },
  {
    id: 'user/postgres',
    label: 'user/postgres',
    shortLabel: 'user/pg',
    kind: 'db',
    layer: 'Storage adapter',
    summary: 'Postgres user repository with lower-cased email triggers, timed suspension fields, and RLS pool scoping.',
    pos: ringPos(4.55, -0.8, 8, 12, -Math.PI / 2),
  },
  {
    id: 'org/postgres',
    label: 'org/postgres',
    shortLabel: 'org/pg',
    kind: 'db',
    layer: 'Storage adapter',
    summary: 'Tenants, pools, applications, host map, quotas, and platform-role protected suspension triggers.',
    pos: ringPos(4.55, -0.8, 9, 12, -Math.PI / 2),
  },
  {
    id: 'oauth/postgres',
    label: 'oauth/postgres + cimd',
    shortLabel: 'oauth/pg',
    kind: 'db',
    layer: 'Storage + MCP',
    summary:
      'Persists OAuth 2.1 codes, refresh families, grants, and consents alongside oauth/cimd dynamic client resolver.',
    pos: ringPos(4.55, -0.8, 10, 12, -Math.PI / 2),
  },
  {
    id: 'pat-sa/postgres',
    label: 'pat + sa postgres',
    shortLabel: 'pat/sa pg',
    kind: 'db',
    layer: 'Storage adapters',
    summary: 'pat/postgres and serviceaccount/postgres stores verified by shared storetest conformance suites.',
    pos: ringPos(4.55, -0.8, 11, 12, -Math.PI / 2),
  },
];

const ADAPTER_EDGES: SceneEdge[] = [
  { from: 'auth/postgres', to: 'auth', tone: 'accent' },
  { from: 'auth/valkey', to: 'auth', tone: 'accent' },
  { from: 'auth/jwt', to: 'auth', tone: 'warn' },
  { from: 'auth/argon2id', to: 'auth', tone: 'warn' },
  { from: 'auth/totp', to: 'auth', tone: 'warn' },
  { from: 'auth/webauthn', to: 'auth', tone: 'warn' },
  { from: 'auth/hibp', to: 'auth', tone: 'warn' },
  { from: 'auth/oidc', to: 'auth', tone: 'accent' },
  { from: 'user/postgres', to: 'user', tone: 'accent' },
  { from: 'org/postgres', to: 'org', tone: 'accent' },
  { from: 'oauth/postgres', to: 'oauth', tone: 'accent' },
  { from: 'pat-sa/postgres', to: 'pat', tone: 'accent' },
  { from: 'pat-sa/postgres', to: 'serviceaccount', tone: 'accent' },
  { from: 'user', to: 'auth', tone: 'muted' },
  { from: 'org', to: 'auth', tone: 'muted' },
  { from: 'oauth', to: 'auth', tone: 'muted' },
  { from: 'pat', to: 'auth', tone: 'muted' },
  { from: 'serviceaccount', to: 'auth', tone: 'muted' },
];

// 3. Integrations — companion modules, datastores, external protocols, test fakes
const INTEGRATION_NODES: SceneNode[] = [
  {
    id: 'core',
    label: 'go.ralva.dev/identity/v3',
    shortLabel: 'identity/v3',
    kind: 'core',
    layer: 'In-process library',
    summary: 'Imported directly as a Go module. Zero network hop for session checks, RBAC, and account operations.',
    pos: [0, 0.25, 0],
    scale: 1.3,
  },
  {
    id: 'gin',
    label: 'identity/gin',
    shortLabel: 'gin',
    kind: 'integration',
    layer: 'Companion module',
    summary:
      'HTTP edge adapter: CSRF, trusted proxies, cookie auth, passkey/device routes, and ADR 0013 ML-DSA split cookies.',
    pos: [-3.4, 0.9, -1.2],
  },
  {
    id: 'otel',
    label: 'identity/otel',
    shortLabel: 'otel',
    kind: 'integration',
    layer: 'Companion module',
    summary: 'OpenTelemetry observer emitting typed, PII-free login, refresh, and impersonation telemetry.',
    pos: [3.4, 1.0, -1.1],
  },
  {
    id: 'mirror',
    label: 'client & mirror',
    shortLabel: 'mirror',
    kind: 'integration',
    layer: 'Remote / hybrid',
    summary:
      'Remote HTTP client plus hybrid validator with v3.15.0 WithApplication and WithOAuthAccessValidator options.',
    pos: [-3.5, 0.5, 1.9],
  },
  {
    id: 'mcp',
    label: 'MCP Clients',
    shortLabel: 'MCP 2.1',
    kind: 'policy',
    layer: 'OAuth 2.1 + CIMD',
    summary:
      'Model Context Protocol clients authenticate via PKCE S256, RFC 8707 resource binding, and RFC 7009 revocation.',
    pos: [3.6, 0.6, 1.8],
  },
  {
    id: 'postgres',
    label: 'Postgres 18',
    shortLabel: 'Postgres',
    kind: 'db',
    layer: 'Primary store',
    summary:
      'Two roles: non-owner app role bound by FORCE RLS and BYPASSRLS platform role for migrations and pool CRUD.',
    pos: [-1.7, -1.75, 0.5],
  },
  {
    id: 'valkey',
    label: 'Valkey',
    shortLabel: 'Valkey',
    kind: 'adapter',
    layer: 'Ephemeral state',
    summary:
      'Sub-millisecond PermCache, PreAuthStore, WebAuthn ceremonies, TOTP replay guard, and sliding-window throttling.',
    pos: [1.7, -1.75, 0.5],
  },
  {
    id: 'contracts',
    label: 'go.ralva.dev/contracts',
    shortLabel: 'contracts',
    kind: 'leaf',
    layer: 'Test fakes (6f2f404)',
    summary: 'Hosts fakehttp and fakeidentity in-process HTTP/Connect fakes alongside identitytest in-memory helpers.',
    pos: [0, 2.05, -2.1],
  },
];

const INTEGRATION_EDGES: SceneEdge[] = [
  { from: 'gin', to: 'core', tone: 'accent', bidirectional: true },
  { from: 'core', to: 'otel', tone: 'accent' },
  { from: 'mirror', to: 'core', tone: 'accent', bidirectional: true },
  { from: 'mcp', to: 'core', tone: 'warn', bidirectional: true },
  { from: 'core', to: 'postgres', tone: 'accent', bidirectional: true },
  { from: 'core', to: 'valkey', tone: 'accent', bidirectional: true },
  { from: 'contracts', to: 'core', tone: 'muted' },
];

// 4. Flows — shared topology with 3 selectable animated journeys
const FLOW_NODES: SceneNode[] = [
  {
    id: 'client',
    label: 'Client / Browser',
    shortLabel: 'client',
    kind: 'integration',
    layer: 'Edge request',
    summary: 'Browser, mobile app, or MCP client issuing HTTPS requests or presenting cookies/Bearer tokens.',
    pos: [-4.7, 0.4, 0],
  },
  {
    id: 'service',
    label: 'identity.Service',
    shortLabel: 'service',
    kind: 'core',
    layer: 'Use-case root',
    summary: 'Entry point coordinating host resolution, auth checks, user state, and audit outcomes.',
    pos: [-2.0, 0.9, 0],
    scale: 1.15,
  },
  {
    id: 'limiter',
    label: 'AttemptLimiter / Scope',
    shortLabel: 'guard',
    kind: 'policy',
    layer: 'Valkey / context',
    summary: 'Checks IP+email login throttle or populates scope.Context with pool and application IDs.',
    pos: [-0.2, 0.15, -2.0],
  },
  {
    id: 'hasher',
    label: 'Argon2id / tokenhash',
    shortLabel: 'crypto',
    kind: 'policy',
    layer: 'Verification',
    summary: 'Verifies password hashes (transparently flagging bcrypt for rehash) or computes SHA-256 tokenhash.Sum.',
    pos: [0.2, 0.95, 1.9],
  },
  {
    id: 'preauth',
    label: 'PreAuth / TOTP',
    shortLabel: '2FA',
    kind: 'adapter',
    layer: 'Valkey state',
    summary: 'Short-lived pre-auth challenge stored when TOTP is enabled; consumed atomically on CompleteTwoFA.',
    pos: [2.2, 1.35, -1.35],
  },
  {
    id: 'issuer',
    label: 'TokenIssuer',
    shortLabel: 'issuer',
    kind: 'policy',
    layer: 'EdDSA / ML-DSA-65',
    summary: 'Signs access JWT (split across name and name.1 if >4,096 B) and generates opaque refresh token.',
    pos: [2.5, 0.2, 1.35],
  },
  {
    id: 'store',
    label: 'Postgres FORCE RLS',
    shortLabel: 'RLS DB',
    kind: 'db',
    layer: 'Transaction-local',
    summary: 'Runs set_config(app.pool_id, ..., true) before reading, rotating, or revoking token families.',
    pos: [4.6, -0.55, 0],
    scale: 1.18,
  },
];

const FLOW_EDGES: SceneEdge[] = [
  { from: 'client', to: 'service', tone: 'accent' },
  { from: 'service', to: 'limiter', tone: 'muted' },
  { from: 'service', to: 'hasher', tone: 'muted' },
  { from: 'limiter', to: 'preauth', tone: 'muted' },
  { from: 'hasher', to: 'issuer', tone: 'muted' },
  { from: 'preauth', to: 'issuer', tone: 'muted' },
  { from: 'issuer', to: 'store', tone: 'warn' },
  { from: 'hasher', to: 'store', tone: 'muted' },
  { from: 'limiter', to: 'store', tone: 'warn' },
];

export const SCENE_GRAPHS: Record<SceneMode, SceneGraph> = {
  domains: {
    id: 'domains',
    title: 'Vertical slices & inward dependency ranks',
    subtitle: 'Click any hexagonal node to inspect its boundary. Dependencies point inward from root to leaves to RLS.',
    nodes: DOMAIN_NODES,
    edges: DOMAIN_EDGES,
    cameraPos: [7.2, 5.2, 7.6],
    target: [0, -0.55, 0],
  },
  adapters: {
    id: 'adapters',
    title: 'Hexagonal ports & swappable adapters',
    subtitle: 'Concrete drivers, caches, and crypto homes sit in the outer ring and implement narrow slice ports.',
    nodes: [...ADAPTER_SLICES, ...ADAPTER_RING],
    edges: ADAPTER_EDGES,
    cameraPos: [9.0, 7.6, 9.2],
    target: [0, 0.1, 0],
  },
  integrations: {
    id: 'integrations',
    title: 'Ecosystem & companion modules',
    subtitle: 'identity runs in-process and connects to HTTP edges, telemetry, datastores, MCP clients, and contracts.',
    nodes: INTEGRATION_NODES,
    edges: INTEGRATION_EDGES,
    cameraPos: [7.6, 5.0, 8.2],
    target: [0, -0.1, 0],
  },
  flows: {
    id: 'flows',
    title: 'Live request & token journeys',
    subtitle:
      'Follow a traveling signal pulse across real identity flows — login with 2FA, refresh reuse guard, and RLS.',
    nodes: FLOW_NODES,
    edges: FLOW_EDGES,
    cameraPos: [0.4, 5.2, 9.6],
    target: [0.1, 0.25, 0],
  },
};

export const FLOW_SPECS: Record<FlowId, FlowSpec> = {
  'login-2fa': {
    id: 'login-2fa',
    label: 'Login & 2FA',
    caption: 'From credentials through throttle, Argon2id verification, TOTP pre-auth, and signed token issuance.',
    steps: [
      {
        nodeId: 'client',
        title: '1. Submit credentials',
        detail: 'Client sends email, password, and device metadata to identity.Service.Login.',
      },
      {
        nodeId: 'service',
        edgeFrom: 'client',
        title: '2. Orchestrate login',
        detail: 'identity.Service delegates authentication inside the request scope.Context.',
      },
      {
        nodeId: 'limiter',
        edgeFrom: 'service',
        title: '3. Check throttle',
        detail: 'AttemptLimiter checks IP + email failure windows before touching password hashing.',
        tone: 'warn',
      },
      {
        nodeId: 'hasher',
        edgeFrom: 'limiter',
        title: '4. Verify Argon2id',
        detail: 'PasswordHasher validates the PHC digest; legacy bcrypt hashes are flagged for transparent rehash.',
      },
      {
        nodeId: 'preauth',
        edgeFrom: 'hasher',
        title: '5. Consume TOTP pre-auth',
        detail: 'When 2FA is enabled, PreAuthStore issues and atomically consumes a short-lived challenge.',
      },
      {
        nodeId: 'issuer',
        edgeFrom: 'preauth',
        title: '6. Sign token pair',
        detail: 'TokenIssuer signs the access JWT (EdDSA or ML-DSA-65) and creates an opaque refresh token.',
      },
      {
        nodeId: 'store',
        edgeFrom: 'issuer',
        title: '7. Persist hashed digests',
        detail: 'Only tokenhash.Sum digests are written inside a pool-scoped Postgres RLS transaction.',
        tone: 'warn',
      },
    ],
  },
  'refresh-reuse': {
    id: 'refresh-reuse',
    label: 'Refresh reuse guard',
    caption:
      'Atomic rotation of opaque refresh tokens — presenting an already-rotated token revokes the entire family.',
    steps: [
      {
        nodeId: 'client',
        title: '1. Present raw refresh token',
        detail: 'Client calls RefreshToken after the short-lived access JWT expires.',
      },
      {
        nodeId: 'service',
        edgeFrom: 'client',
        title: '2. Dispatch auth.Refresh',
        detail: 'identity.Service routes the refresh request with device context.',
      },
      {
        nodeId: 'hasher',
        edgeFrom: 'service',
        title: '3. Digest via tokenhash.Sum',
        detail: 'Raw secret is never queried directly; only its SHA-256 digest crosses the database boundary.',
      },
      {
        nodeId: 'store',
        edgeFrom: 'hasher',
        title: '4. Lookup & rotate atomically',
        detail: 'If already rotated, RevokeAllRefreshTokens + RevokeAllAccessTokens fires and returns ErrTokenReuse.',
        tone: 'warn',
      },
      {
        nodeId: 'issuer',
        edgeFrom: 'store',
        title: '5. Issue replacement pair',
        detail: 'When valid and user is active, TokenIssuer signs a fresh access JWT and rotated refresh token.',
      },
    ],
  },
  'host-rls': {
    id: 'host-rls',
    label: 'Host → Scope → RLS',
    caption: 'Multi-tenant isolation enforced by transaction-local Postgres session variables on every query.',
    steps: [
      {
        nodeId: 'client',
        title: '1. Incoming request host',
        detail: 'Request arrives for app.example.com at the HTTP or Connect edge.',
      },
      {
        nodeId: 'service',
        edgeFrom: 'client',
        title: '2. Resolve host map',
        detail: 'Edge maps host → application row, supplying both pool and application code.',
      },
      {
        nodeId: 'limiter',
        edgeFrom: 'service',
        title: '3. Attach scope.Context',
        detail: 'Pool and application IDs travel on context.Context (tenant is derived from pool, never a claim).',
      },
      {
        nodeId: 'store',
        edgeFrom: 'limiter',
        title: '4. set_config & FORCE RLS',
        detail: 'set_config(app.pool_id, ..., true) scopes the transaction. Unscoped app-role queries read zero rows.',
        tone: 'warn',
      },
    ],
  },
};

export const SCENE_TABS: { id: SceneMode; label: string }[] = [
  { id: 'domains', label: 'Domains' },
  { id: 'adapters', label: 'Adapters' },
  { id: 'integrations', label: 'Integrations' },
  { id: 'flows', label: 'Flows' },
];
