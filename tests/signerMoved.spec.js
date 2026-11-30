// The old signer address after the move (#60): an old bridge framing it is told
// why sign-in stopped, and fails at once instead of timing out.
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { APP, BUNKER, expect, test } from './fixtures.js';

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');

test('an old bridge framing the moved page logs SIGNER_MOVED and reports signed out', async ({
  page,
  pages,
}) => {
  await page.route(`${BUNKER}/signer.html*`, (route) =>
    route.fulfill({ path: path.join(root, 'portal/signerMoved.html'), contentType: 'text/html' })
  );
  const errors = [];
  page.on('console', (m) => m.type() === 'error' && errors.push(m.text()));
  pages.set(
    '/',
    `<!doctype html><html><head><script src="${BUNKER}/nostr-bridge.js"></script></head><body></body></html>`
  );
  await page.goto(APP + '/');
  const started = Date.now();
  await page.evaluate((bunkerOrigin) => {
    window.states = [];
    NostrBridge.onAuthChange((s) => window.states.push(s.loggedIn));
    NostrBridge.init({ bunkerOrigin, forceIframe: true });
  }, BUNKER);
  await expect
    .poll(() => errors.join('\n'))
    .toMatch(/signer error SIGNER_MOVED: The signer moved to https:\/\/signer\.shardsigner\.com/);
  await expect.poll(() => page.evaluate(() => window.states.at(-1))).toBe(false);
  expect(Date.now() - started).toBeLessThan(5000);
});
