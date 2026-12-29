/**
 * Multi-route static prerender after `vite build`.
 *
 * Builds src/entry-server.tsx with Vite SSR, renders every route into static
 * dist/<route>/index.html with route-specific title/description/canonical/OG tags
 * and JSON-LD SoftwareSourceCode metadata, then removes the temporary SSR dir.
 */
import { mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { build } from 'vite';

const SITE = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const DIST = join(SITE, 'dist');
const SSR_OUT = join(SITE, '.ssr');
const SITE_URL = (process.env.SITE_URL ?? '').replace(/\/$/, '');

const template = readFileSync(join(DIST, 'index.html'), 'utf8');

await build({
  root: SITE,
  logLevel: 'silent',
  build: {
    ssr: join(SITE, 'src/entry-server.tsx'),
    outDir: SSR_OUT,
    emptyOutDir: true,
    rollupOptions: { output: { format: 'esm' } },
  },
});

const serverEntry = await import(pathToFileURL(join(SSR_OUT, 'entry-server.js')).href);
const { render, ROUTES } = serverEntry;

function escapeAttr(value) {
  return value.replaceAll('&', '&amp;').replaceAll('"', '&quot;').replaceAll('<', '&lt;').replaceAll('>', '&gt;');
}

function buildMetaTags(route) {
  const canonical = SITE_URL ? `${SITE_URL}${route.path === '/' ? '/' : `${route.path}/`}` : '';
  const ogImage = SITE_URL ? `${SITE_URL}/og.png` : '/og.png';
  const tags = [
    `<meta property="og:type" content="website" />`,
    `<meta property="og:site_name" content="identity" />`,
    `<meta property="og:title" content="${escapeAttr(route.title)}" />`,
    `<meta property="og:description" content="${escapeAttr(route.description)}" />`,
    `<meta property="og:image" content="${escapeAttr(ogImage)}" />`,
    `<meta property="og:image:width" content="1200" />`,
    `<meta property="og:image:height" content="630" />`,
    `<meta property="og:image:alt" content="${escapeAttr(route.title)}" />`,
    `<meta name="twitter:card" content="summary_large_image" />`,
    `<meta name="twitter:title" content="${escapeAttr(route.title)}" />`,
    `<meta name="twitter:description" content="${escapeAttr(route.description)}" />`,
    `<meta name="twitter:image" content="${escapeAttr(ogImage)}" />`,
  ];
  if (canonical) {
    tags.unshift(`<link rel="canonical" href="${escapeAttr(canonical)}" />`);
    tags.push(`<meta property="og:url" content="${escapeAttr(canonical)}" />`);
  }
  return tags.join('\n    ');
}

for (const route of ROUTES) {
  const html = render(route.path);
  let doc = template;
  doc = doc.replace(/<title>[\s\S]*?<\/title>/, `<title>${escapeAttr(route.title)}</title>`);
  doc = doc.replace(
    /<meta\s+name="description"\s+content="[^"]*"\s*\/>/,
    `<meta name="description" content="${escapeAttr(route.description)}" />`,
  );
  doc = doc.replace('<!--site-meta-->', buildMetaTags(route));
  doc = doc.replace('<div id="root"></div>', `<div id="root">${html}</div>`);

  if (route.path === '/') {
    const ld = {
      '@context': 'https://schema.org',
      '@type': 'SoftwareSourceCode',
      name: 'identity',
      programmingLanguage: 'Go',
      license: 'https://opensource.org/licenses/MIT',
      description: route.description,
      ...(SITE_URL && { url: `${SITE_URL}/` }),
    };
    doc = doc.replace('</head>', `<script type="application/ld+json">${JSON.stringify(ld)}</script>\n  </head>`);
  }

  const outFile = route.path === '/' ? join(DIST, 'index.html') : join(DIST, route.path.slice(1), 'index.html');
  mkdirSync(dirname(outFile), { recursive: true });
  writeFileSync(outFile, doc);
}

if (SITE_URL) {
  const urls = ROUTES.map((r) => `  <url><loc>${SITE_URL}${r.path === '/' ? '/' : `${r.path}/`}</loc></url>`).join(
    '\n',
  );
  writeFileSync(
    join(DIST, 'sitemap.xml'),
    `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${urls}\n</urlset>\n`,
  );
  const robotsFile = join(DIST, 'robots.txt');
  const robots = readFileSync(robotsFile, 'utf8').trimEnd();
  writeFileSync(robotsFile, `${robots}\nSitemap: ${SITE_URL}/sitemap.xml\n`);
}

rmSync(SSR_OUT, { recursive: true, force: true });
console.log(`prerender: wrote ${ROUTES.length} routes into dist/`);
