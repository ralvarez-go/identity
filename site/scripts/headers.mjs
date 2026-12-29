/**
 * Header & strict CSP verification gate across ALL 9 prerendered routes, plus og.png 1200x630 check.
 */
import { createHash } from 'node:crypto';
import { createReadStream, existsSync, readFileSync, statSync } from 'node:fs';
import { createServer } from 'node:http';
import { dirname, extname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright-core';

import { chromePath } from './chrome.mjs';

const SITE = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const DIST = join(SITE, 'dist');
const HEADERS = join(DIST, '_headers');
const PLACEHOLDER = '__INLINE_SCRIPT_SHA256__';
const ROUTES = ['/', '/concepts', '/quickstart', '/guides', '/adapters', '/cli', '/security', '/api', '/changelog'];

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.woff2': 'font/woff2',
  '.json': 'application/json',
  '.txt': 'text/plain; charset=utf-8',
  '.xml': 'application/xml; charset=utf-8',
};

function parseHeaders(text) {
  const rules = [];
  let current = null;
  for (const raw of text.split('\n')) {
    const line = raw.trimEnd();
    if (!line.trim() || line.trim().startsWith('#')) continue;
    if (!/^\s/.test(line)) {
      current = { pattern: line.trim(), headers: {} };
      rules.push(current);
    } else if (current) {
      const idx = line.indexOf(':');
      if (idx > 0) {
        current.headers[line.slice(0, idx).trim()] = line.slice(idx + 1).trim();
      }
    }
  }
  return rules;
}

function matches(pattern, pathname) {
  if (pattern.endsWith('*')) return pathname.startsWith(pattern.slice(0, -1));
  return pathname === pattern;
}

function readPngSize(file) {
  const buf = readFileSync(file);
  if (buf.length < 24 || buf.toString('ascii', 1, 4) !== 'PNG') {
    throw new Error(`headers: ${file} is not a valid PNG`);
  }
  return { width: buf.readUInt32BE(16), height: buf.readUInt32BE(20) };
}

const rawHeaders = readFileSync(HEADERS, 'utf8');
if (rawHeaders.includes(PLACEHOLDER)) {
  throw new Error('headers: dist/_headers still contains unreplaced CSP placeholder');
}
if (rawHeaders.includes("'unsafe-inline'")) {
  throw new Error("headers: CSP must not contain 'unsafe-inline'");
}

// Verify og.png exists and matches 1200x630
const ogFile = join(DIST, 'og.png');
if (!existsSync(ogFile)) throw new Error('headers: dist/og.png is missing; run node scripts/og.mjs');
const ogSize = readPngSize(ogFile);
if (ogSize.width !== 1200 || ogSize.height !== 630) {
  throw new Error(`headers: dist/og.png must be 1200x630, got ${ogSize.width}x${ogSize.height}`);
}

// Verify every prerendered route carries identical inline script hash + og:image tag
const html = readFileSync(join(DIST, 'index.html'), 'utf8');
const inline = [
  ...html.matchAll(/<script(?![^>]*\bsrc=)(?![^>]*type="application\/ld\+json")[^>]*>([\s\S]*?)<\/script>/gi),
].map((m) => m[1]);
if (inline.length !== 1) throw new Error(`headers: expected 1 inline script, found ${inline.length}`);
const expectedHash = `sha256-${createHash('sha256').update(inline[0], 'utf8').digest('base64')}`;
if (!rawHeaders.includes(expectedHash)) {
  throw new Error(`headers: CSP hash mismatch — expected ${expectedHash}`);
}

const failures = [];
for (const route of ROUTES) {
  const file = route === '/' ? join(DIST, 'index.html') : join(DIST, route.slice(1), 'index.html');
  if (!existsSync(file)) {
    failures.push(`missing prerendered file for ${route}`);
    continue;
  }
  const doc = readFileSync(file, 'utf8');
  if (!doc.includes('property="og:image"')) failures.push(`${route}: missing og:image meta`);
  if (!doc.includes('name="twitter:card" content="summary_large_image"')) {
    failures.push(`${route}: missing summary_large_image card`);
  }
  const scripts = [
    ...doc.matchAll(/<script(?![^>]*\bsrc=)(?![^>]*type="application\/ld\+json")[^>]*>([\s\S]*?)<\/script>/gi),
  ].map((m) => m[1]);
  if (scripts.length !== 1) {
    failures.push(`${route}: expected 1 inline script, got ${scripts.length}`);
  } else {
    const hash = `sha256-${createHash('sha256').update(scripts[0], 'utf8').digest('base64')}`;
    if (hash !== expectedHash) failures.push(`${route}: inline script hash mismatch`);
  }
}

const rules = parseHeaders(rawHeaders);
const server = createServer((req, res) => {
  const urlPath = (req.url ?? '/').split('?')[0];
  let filePath = join(DIST, urlPath === '/' ? 'index.html' : urlPath);
  if (!existsSync(filePath) || statSync(filePath).isDirectory()) {
    const nested = join(DIST, urlPath, 'index.html');
    if (existsSync(nested)) filePath = nested;
  }
  if (!existsSync(filePath) || statSync(filePath).isDirectory()) {
    res.writeHead(404);
    res.end('Not found');
    return;
  }
  for (const rule of rules) {
    if (matches(rule.pattern, urlPath)) {
      for (const [k, v] of Object.entries(rule.headers)) res.setHeader(k, v);
    }
  }
  res.setHeader('Content-Type', MIME[extname(filePath)] ?? 'application/octet-stream');
  createReadStream(filePath).pipe(res);
});

await new Promise((r) => server.listen(0, '127.0.0.1', r));
const { port } = server.address();
const base = `http://127.0.0.1:${port}`;

const browser = await chromium.launch({ executablePath: chromePath() });
try {
  const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 } });
  const page = await ctx.newPage();
  page.on('pageerror', (e) => failures.push(`pageerror: ${e.message}`));
  page.on('console', (m) => {
    if (m.type() === 'error') failures.push(`console.error: ${m.text()}`);
  });

  for (const route of ROUTES) {
    const resp = await page.goto(`${base}${route}`, { waitUntil: 'networkidle' });
    if (resp?.status() !== 200) failures.push(`${route}: HTTP ${resp?.status()}`);
    const csp = resp?.headers()['content-security-policy'] ?? '';
    if (!csp.includes(expectedHash)) failures.push(`${route}: missing CSP hash header`);
    if (csp.includes("'unsafe-inline'")) failures.push(`${route}: CSP contains unsafe-inline`);
    const rootLen = await page.evaluate(() => document.getElementById('root')?.textContent?.length ?? 0);
    if (rootLen < 200) failures.push(`${route}: rendered root unexpectedly short (${rootLen})`);
  }

  await page.goto(`${base}/`, { waitUntil: 'networkidle' });
  const loadedFonts = await page.evaluate(async () => {
    await document.fonts.ready;
    return [...document.fonts].filter((f) => f.status === 'loaded').map((f) => f.family);
  });
  if (!loadedFonts.some((f) => f.includes('Inter'))) {
    failures.push(`Inter webfont failed to load (loaded: ${loadedFonts.join(', ')})`);
  }
} finally {
  await browser.close();
  server.close();
}

if (failures.length) {
  console.error('headers gate FAILED:');
  for (const e of failures) console.error(' -', e);
  process.exit(1);
}
console.log(
  `headers: ${ROUTES.length} routes, strict CSP (${expectedHash}), og.png (${ogSize.width}x${ogSize.height}), and fonts passed.`,
);
