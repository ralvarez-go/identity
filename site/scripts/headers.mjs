/**
 * Header & strict CSP verification gate against dist/ served with Cloudflare-like _headers.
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

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.svg': 'image/svg+xml',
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

const rawHeaders = readFileSync(HEADERS, 'utf8');
if (rawHeaders.includes(PLACEHOLDER)) {
  throw new Error('headers: dist/_headers still contains unreplaced CSP placeholder');
}

const html = readFileSync(join(DIST, 'index.html'), 'utf8');
const inline = [
  ...html.matchAll(/<script(?![^>]*\bsrc=)(?![^>]*type="application\/ld\+json")[^>]*>([\s\S]*?)<\/script>/gi),
].map((m) => m[1]);
if (inline.length !== 1) throw new Error(`headers: expected 1 inline script, found ${inline.length}`);
const expectedHash = `sha256-${createHash('sha256').update(inline[0], 'utf8').digest('base64')}`;
if (!rawHeaders.includes(expectedHash)) {
  throw new Error(`headers: CSP hash mismatch — expected ${expectedHash}`);
}
if (rawHeaders.includes("'unsafe-inline'")) {
  throw new Error("headers: CSP must not contain 'unsafe-inline'");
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

const errors = [];
const browser = await chromium.launch({ executablePath: chromePath() });
try {
  const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 } });
  const page = await ctx.newPage();
  page.on('pageerror', (e) => errors.push(`pageerror: ${e.message}`));
  page.on('console', (m) => {
    if (m.type() === 'error') errors.push(`console.error: ${m.text()}`);
  });
  await page.goto(`${base}/`, { waitUntil: 'networkidle' });
  const loadedFonts = await page.evaluate(async () => {
    await document.fonts.ready;
    return [...document.fonts].filter((f) => f.status === 'loaded').map((f) => f.family);
  });
  if (!loadedFonts.some((f) => f.includes('Inter'))) {
    errors.push(`Inter webfont failed to load (loaded: ${loadedFonts.join(', ')})`);
  }
  const hasRootText = await page.evaluate(() => document.getElementById('root')?.textContent?.length ?? 0);
  if (hasRootText < 200) errors.push('Rendered root content unexpectedly short');
} finally {
  await browser.close();
  server.close();
}

if (errors.length) {
  console.error('headers gate FAILED:');
  for (const e of errors) console.error(' -', e);
  process.exit(1);
}
console.log(`headers: CSP (${expectedHash}), fonts, and prerendered output passed.`);
