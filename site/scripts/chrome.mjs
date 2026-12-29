import { readdirSync, readFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';

/** The Chrome binary verify/headers drive: $CHROME, else Playwright's newest Chromium or headless shell. */
export function chromePath() {
  if (process.env.CHROME) return process.env.CHROME;
  const base = join(homedir(), '.cache/ms-playwright');
  const candidates = [];
  try {
    for (const dir of readdirSync(base)
      .filter((d) => /^chromium_headless_shell-\d+$/.test(d))
      .sort((a, b) => Number(b.split('-')[1]) - Number(a.split('-')[1]))) {
      candidates.push(join(base, dir, 'chrome-headless-shell-linux64/chrome-headless-shell'));
    }
    for (const dir of readdirSync(base)
      .filter((d) => /^chromium-\d+$/.test(d))
      .sort((a, b) => Number(b.split('-')[1]) - Number(a.split('-')[1]))) {
      candidates.push(join(base, dir, 'chrome-linux64/chrome'));
    }
  } catch {
    return undefined;
  }
  for (const candidate of candidates) {
    try {
      readFileSync(candidate);
      return candidate;
    } catch {
      // keep looking
    }
  }
  return undefined;
}
