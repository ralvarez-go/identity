/**
 * Playwright + axe-core verification gate across all prerendered routes.
 * Checks zero axe violations (wcag2a/aa/21aa/22aa), zero console/page errors,
 * zero horizontal overflow at 1440 and 390, light/dark themes, JS-off reading,
 * and interactive control smoke tests.
 */
import { createReadStream, existsSync, readFileSync, statSync } from 'node:fs';
import { createServer } from 'node:http';
import { dirname, extname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright-core';

import { chromePath } from './chrome.mjs';

const SITE = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const DIST = join(SITE, 'dist');
const AXE_SRC = readFileSync(join(SITE, 'node_modules/axe-core/axe.min.js'), 'utf8');

const ROUTES = ['/', '/concepts', '/quickstart', '/guides', '/adapters', '/cli', '/security', '/api', '/changelog'];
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
  res.setHeader('Content-Type', MIME[extname(filePath)] ?? 'application/octet-stream');
  createReadStream(filePath).pipe(res);
});

await new Promise((r) => server.listen(0, '127.0.0.1', r));
const { port } = server.address();
const base = `http://127.0.0.1:${port}`;

const failures = [];
const browser = await chromium.launch({ executablePath: chromePath() });

async function runAxe(page, label) {
  await page.addScriptTag({ content: AXE_SRC });
  const result = await page.evaluate(() =>
    window.axe.run(document, {
      runOnly: { type: 'tag', values: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22a', 'wcag22aa'] },
    }),
  );
  if (result.violations.length) {
    for (const v of result.violations) {
      failures.push(`${label} axe [${v.id}]: ${v.help} (${v.nodes.length} nodes)`);
    }
  }
}

try {
  // 1. All routes smoke + overflow + pageerror check at 1440 dark + axe on key routes
  const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 }, colorScheme: 'dark' });
  const page = await ctx.newPage();
  page.on('pageerror', (e) => failures.push(`pageerror: ${e.message}`));
  page.on('console', (m) => {
    if (m.type() === 'error') failures.push(`console.error: ${m.text()}`);
  });

  for (const route of ROUTES) {
    const resp = await page.goto(`${base}${route}`, { waitUntil: 'networkidle' });
    if (resp?.status() !== 200) failures.push(`${route}: HTTP ${resp?.status()}`);
    await page.evaluate(async () => {
      window.scrollTo(0, document.body.scrollHeight);
      await new Promise((r) => setTimeout(r, 80));
      window.scrollTo(0, 0);
    });
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth);
    if (overflow) failures.push(`${route} 1440px horizontal overflow`);
    await runAxe(page, `${route} 1440 dark`);
  }

  // Interactive smoke tests on Home
  await page.goto(`${base}/`, { waitUntil: 'networkidle' });
  await page.getByRole('tab', { name: 'ML-DSA cookie split' }).click();
  await page.waitForTimeout(100);
  const rulerVisible = await page.getByText('4,096 B RFC 6265bis limit').isVisible();
  if (!rulerVisible) failures.push('ML-DSA tab did not reveal byte ruler');

  await page.getByRole('tab', { name: 'validate' }).click();
  await page.waitForTimeout(100);
  const cliOk = await page.getByText('identity validate --multi-pool').isVisible();
  if (!cliOk) failures.push('CLI switcher did not update command');

  // Interactive filter smoke test on Adapters
  await page.goto(`${base}/adapters`, { waitUntil: 'networkidle' });
  await page.getByRole('button', { name: 'Crypto & auth' }).click();
  await page.waitForTimeout(100);
  const countText = await page.locator('.filter-meta__count').textContent();
  if (!countText?.startsWith('9 of')) failures.push(`Adapters filter mismatch: ${countText}`);

  // Light theme axe on Home + Security
  await page.addInitScript(() => localStorage.setItem('identity-theme', 'light'));
  for (const route of ['/', '/security', '/adapters']) {
    await page.goto(`${base}${route}`, { waitUntil: 'networkidle' });
    await page.waitForTimeout(150);
    await runAxe(page, `${route} 1440 light`);
  }
  await ctx.close();

  // 2. Mobile 390x844 overflow + axe on Home
  const ctxM = await browser.newContext({ viewport: { width: 390, height: 844 }, colorScheme: 'dark' });
  const pageM = await ctxM.newPage();
  for (const route of ROUTES) {
    await pageM.goto(`${base}${route}`, { waitUntil: 'networkidle' });
    const overflow = await pageM.evaluate(() => document.documentElement.scrollWidth > window.innerWidth);
    if (overflow) failures.push(`${route} 390px horizontal overflow`);
  }
  await pageM.goto(`${base}/`, { waitUntil: 'networkidle' });
  await runAxe(pageM, '/ 390 dark');
  await ctxM.close();

  // 3. JS-off prerendered HTML readability check
  const ctxNoJs = await browser.newContext({ javaScriptEnabled: false, viewport: { width: 1440, height: 900 } });
  const pageNoJs = await ctxNoJs.newPage();
  await pageNoJs.goto(`${base}/`, { waitUntil: 'domcontentloaded' });
  const h1 = await pageNoJs.locator('h1').textContent();
  if (!h1?.includes('Who a user is')) failures.push(`JS-off missing prerendered h1: ${h1}`);
  await ctxNoJs.close();
} finally {
  await browser.close();
  server.close();
}

if (failures.length) {
  console.error(`verify FAILED (${failures.length} issues):`);
  for (const f of failures) console.error(' -', f);
  process.exit(1);
}
console.log(`verify: ${ROUTES.length} routes clean across axe (dark/light/mobile), overflow, smoke tests, and JS-off.`);
