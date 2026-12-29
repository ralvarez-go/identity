/**
 * Counts real figures straight from the identity Go repository and writes
 * src/data/generated.json (git-ignored). Fails loudly if expected sources vanish.
 */
import { execSync } from 'node:child_process';
import { readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const SITE = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const REPO = resolve(SITE, '..');

function countFiles(relDir, predicate) {
  return readdirSync(join(REPO, relDir)).filter(predicate).length;
}

const goMod = readFileSync(join(REPO, 'go.mod'), 'utf8');
const modulePath = goMod.match(/^module\s+(\S+)/m)?.[1];
const goVersion = goMod.match(/^go\s+(\S+)/m)?.[1];
if (!modulePath || !goVersion) {
  throw new Error('gen-data: failed to parse module path or go version from go.mod');
}

const latestTag =
  execSync('git tag --sort=-v:refname', { cwd: REPO, encoding: 'utf8' })
    .split('\n')
    .map((line) => line.trim())
    .find((line) => /^v\d+\.\d+\.\d+$/.test(line)) ?? 'v0.0.0';

const archGate = readFileSync(join(REPO, 'internal/archtest/archgate_test.go'), 'utf8');
const slicesMatch = archGate.match(/var agSlices = \[\]string\{([^}]+)\}/);
const archSlices = slicesMatch ? [...slicesMatch[1].matchAll(/"([^"]+)"/g)].map((m) => m[1]) : [];

const cryptoTest = readFileSync(join(REPO, 'internal/archtest/crypto_test.go'), 'utf8');
const homesMatch = cryptoTest.match(/var cryptoHomes = \[\]string\{([^}]+)\}/);
const cryptoHomes = homesMatch ? [...homesMatch[1].matchAll(/"([^"]+)"/g)].map((m) => m[1]) : [];
const excMatch = cryptoTest.match(/var cryptoExceptions = \[\]string\{([\s\S]*?)\n\}/);
const cryptoExceptions = excMatch ? [...excMatch[1].matchAll(/^\s*"([^"]+)"/gm)].map((m) => m[1]) : [];

const rootGo = readFileSync(join(REPO, 'internal/cli/root.go'), 'utf8');
const cliCmds = [...rootGo.matchAll(/new([A-Z][a-zA-Z]+)Command\(/g)].map((m) => m[1]);

const adrCount = countFiles('docs/adr', (f) => /^\d{4}-.*\.md$/.test(f));
const guideCount = countFiles('docs/guides', (f) => f.endsWith('.md'));
const diagramCount = countFiles('docs/diagrams', (f) => f.endsWith('.mmd'));
const coreMigrationCount = countFiles('migrations', (f) => /^\d+_.*\.sql$/.test(f));
const authAdapterCount = countFiles('auth', (f) => !f.includes('.'));

const data = {
  modulePath,
  goVersion,
  latestTag,
  archSliceCount: archSlices.length,
  archSlices,
  cryptoHomes,
  cryptoHomeCount: cryptoHomes.length,
  cryptoExceptionCount: cryptoExceptions.length,
  adrCount,
  guideCount,
  diagramCount,
  coreMigrationCount,
  cliCommandCount: cliCmds.length,
  authAdapterCount,
  generatedFrom: {
    module: modulePath,
    tag: latestTag,
    go: goVersion,
  },
};

const out = join(SITE, 'src/data/generated.json');
writeFileSync(out, `${JSON.stringify(data, null, 2)}\n`);
console.log(
  `gen-data: ${modulePath} ${latestTag} (go ${goVersion}) — ${adrCount} ADRs, ${guideCount} guides, ${diagramCount} diagrams, ${cryptoHomes.length} crypto homes (${cryptoExceptions.length} exceptions), ${coreMigrationCount} core migrations`,
);
