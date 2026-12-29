/**
 * Writes the SHA-256 hash of the inline boot script from dist/index.html into dist/_headers.
 * scripts/headers.mjs recomputes the hash and fails on drift.
 */
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const SITE = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const PLACEHOLDER = '__INLINE_SCRIPT_SHA256__';
const html = readFileSync(resolve(SITE, 'dist/index.html'), 'utf8');

const inline = [
  ...html.matchAll(/<script(?![^>]*\bsrc=)(?![^>]*type="application\/ld\+json")[^>]*>([\s\S]*?)<\/script>/gi),
].map((m) => m[1]);
if (inline.length !== 1) {
  throw new Error(`gen-headers: expected 1 inline script in dist/index.html, found ${inline.length}`);
}
const hash = `sha256-${createHash('sha256').update(inline[0], 'utf8').digest('base64')}`;

const file = resolve(SITE, 'dist/_headers');
const headers = readFileSync(file, 'utf8');
if (!headers.includes(PLACEHOLDER)) {
  throw new Error(`gen-headers: dist/_headers missing ${PLACEHOLDER}`);
}
writeFileSync(file, headers.replaceAll(PLACEHOLDER, hash));
console.log(`gen-headers: ${hash} (${inline[0].length} bytes)`);
