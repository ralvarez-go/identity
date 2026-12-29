/**
 * Typed data constants for landing page diagrams, interactive widgets, and principles.
 */

export type PrincipleGlyphId = 'packaging' | 'hexagonal' | 'slices' | 'boundaries' | 'rls';

export interface PrincipleItem {
  id: PrincipleGlyphId;
  title: string;
  body: string;
  code?: string;
  bodyAfter?: string;
}

export const CORE_PRINCIPLES: readonly PrincipleItem[] = [
  {
    id: 'packaging',
    title: 'Packaging, not topology',
    body: 'Code reuse is a shared Go module imported in-process — not a fleet of microservices or a hosted IdP.',
  },
  {
    id: 'hexagonal',
    title: 'Hexagonal ports',
    body: 'Dependencies point strictly inward. Domain packages import no database driver, HTTP router, or crypto library.',
  },
  {
    id: 'slices',
    title: 'Vertical slices',
    body: 'Each domain owns its ports, stores, and migrations. Extracting one is a folder move, not a refactor.',
  },
  {
    id: 'boundaries',
    title: 'Coarse boundaries',
    body: 'Ports speak in plain serializable Go structs, so the same contract works in-process or over Connect RPC.',
  },
  {
    id: 'rls',
    title: 'Postgres RLS isolation',
    body: 'Apps reach identity data only through separate roles and transaction-local',
    code: 'app.pool_id',
    bodyAfter: 'row policies.',
  },
];

export const HERO_SLICE_LABELS: readonly string[] = ['auth', 'user', 'org', 'oauth', 'pat', 'sa'];
export const HERO_WARN_SLICE = 'oauth';

export interface CryptoHomeNode {
  x: number;
  y: number;
  label: string;
  spokeX: number;
  spokeY: number;
}

export const CRYPTO_HOME_NODES: readonly CryptoHomeNode[] = [
  { x: 100, y: 18, label: 'jwt', spokeX: 100, spokeY: 50 },
  { x: 158, y: 46, label: 'arg', spokeX: 133, spokeY: 66 },
  { x: 172, y: 108, label: 'totp', spokeX: 141, spokeY: 101 },
  { x: 136, y: 160, label: 'web', spokeX: 118, spokeY: 130 },
  { x: 64, y: 160, label: 'pwd', spokeX: 82, spokeY: 130 },
  { x: 28, y: 108, label: 'hibp', spokeX: 59, spokeY: 101 },
  { x: 42, y: 46, label: 'oid', spokeX: 67, spokeY: 66 },
];

export const COOKIE_LIMIT_BYTES = 4096;
export const COOKIE_SCALE_MAX_BYTES = 5600;
export const COOKIE_ENCODING_TAGS: readonly string[] = ['enc:v<N>:', 'h3:v<N>:'];

export interface CookieBudgetEntry {
  id: 'eddsa' | 'mldsa44' | 'mldsa65' | 'split';
  shortLabel: string;
  fullLabel: string;
  bytes: number;
  compactSizeLabel: string;
  fullSizeLabel: string;
  barClass: string;
}

export const COOKIE_BUDGET_ENTRIES: readonly CookieBudgetEntry[] = [
  {
    id: 'eddsa',
    shortLabel: 'Ed25519',
    fullLabel: 'EdDSA (Ed25519)',
    bytes: 598,
    compactSizeLabel: '598 B',
    fullSizeLabel: '598 B — 1 cookie',
    barClass: 'eddsa',
  },
  {
    id: 'mldsa44',
    shortLabel: 'ML-DSA-44',
    fullLabel: 'ML-DSA-44',
    bytes: 3744,
    compactSizeLabel: '3,744 B',
    fullSizeLabel: '3,744 B — 352 B margin',
    barClass: 'mldsa44',
  },
  {
    id: 'mldsa65',
    shortLabel: 'ML-DSA-65',
    fullLabel: 'ML-DSA-65 (single cookie)',
    bytes: 4929,
    compactSizeLabel: '4,929 B',
    fullSizeLabel: '4,929 B — silently dropped',
    barClass: 'mldsa65',
  },
  {
    id: 'split',
    shortLabel: 'ML-DSA-65',
    fullLabel: 'ML-DSA-65 (gin split cookies)',
    bytes: 4929,
    compactSizeLabel: '2 cookies',
    fullSizeLabel: 'name + name.1 — kept',
    barClass: 'split',
  },
];

export type RlsPoolChoice = 'unset' | 'pool_a' | 'pool_b';

export const RLS_POOL_OPTIONS: readonly RlsPoolChoice[] = ['unset', 'pool_a', 'pool_b'];

export interface RlsSampleRow {
  id: string;
  pool: Exclude<RlsPoolChoice, 'unset'>;
  email: string;
}

export const RLS_SAMPLE_ROWS: readonly RlsSampleRow[] = [
  { id: 'u_01', pool: 'pool_a', email: 'ada@acme.test' },
  { id: 'u_02', pool: 'pool_b', email: 'lin@nova.test' },
  { id: 'u_03', pool: 'pool_a', email: 'max@acme.test' },
  { id: 'u_04', pool: 'pool_b', email: 'sara@nova.test' },
];
