// The real window.nostr.js the bridge loads, from the npm package: the browser
// checks the bridge's hash on it. Fetched once into node_modules/.cache; not a
// dependency, as its own dependencies come from a registry npm isn't set up for.
import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, renameSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type { BrowserContext } from '@playwright/test';

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const bridge = readFileSync(path.join(root, 'nostr-bridge.js'), 'utf8');
const [, url = '', version = '', file = ''] =
  bridge.match(
    /WNJ_SRC = '(https:\/\/cdn\.jsdelivr\.net\/npm\/window\.nostr\.js@([\d.]+)\/([^']+))'/
  ) ?? [];

function packageFile(): string {
  const cache = path.join(root, 'node_modules/.cache/window.nostr.js');
  const dir = path.join(cache, version);
  if (!existsSync(dir)) {
    mkdirSync(cache, { recursive: true });
    const tmp = mkdtempSync(path.join(cache, 'tmp-'));
    execFileSync('npm', ['pack', `window.nostr.js@${version}`, '--pack-destination', tmp], {
      cwd: tmp,
    });
    execFileSync('tar', ['xzf', `window.nostr.js-${version}.tgz`], { cwd: tmp });
    try {
      renameSync(tmp, dir);
    } catch (e) {
      if (!existsSync(dir)) throw e; // another worker was first
    }
  }
  return readFileSync(path.join(dir, 'package', file), 'utf8');
}

export async function serveWindowNostrJs(context: BrowserContext): Promise<void> {
  const body = packageFile();
  await context.route(url, (route) =>
    route.fulfill({
      contentType: 'application/javascript; charset=utf-8',
      headers: { 'access-control-allow-origin': '*' },
      body,
    })
  );
}
