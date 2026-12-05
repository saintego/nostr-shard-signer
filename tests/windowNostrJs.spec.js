// Signing in with window.nostr.js's bunker connection: the bridge follows it,
// from the pointer window.nostr.js keeps in localStorage.
import { APP, BUNKER, bridgePage, expect, PUBKEY, test } from './fixtures.js';

// The fake script can't have the pinned one's hash.
test.use({ bridgePatch: { from: 's.integrity = WNJ_INTEGRITY;', to: '' } });

const fakeWnj = `window.nostr = {
  isWnj: true,
  getPublicKey: async () => '${PUBKEY}',
  signEvent: async (e) => ({ ...e, pubkey: '${PUBKEY}', id: 'i', sig: 's' }),
};`;

const loggedIn = (page) => page.evaluate(() => window.auth.at(-1)?.loggedIn);
const setPointer = (page) =>
  page.evaluate(() => localStorage.setItem('wnj:bunkerPointer', '{"bunker":"x"}'));
const removePointer = (page) => page.evaluate(() => localStorage.removeItem('wnj:bunkerPointer'));

async function open(page) {
  await page.goto(`${APP}/`);
  await page.evaluate((bunkerOrigin) => {
    window.auth = [];
    NostrBridge.onAuthChange((s) => window.auth.push(s));
    return NostrBridge.init({ bunkerOrigin, nostrOnly: true });
  }, BUNKER);
}

test.beforeEach(async ({ page, pages }) => {
  pages.set('/', bridgePage);
  await page.route('https://cdn.jsdelivr.net/npm/window.nostr.js@*/**', (route) =>
    route.fulfill({
      contentType: 'text/javascript',
      headers: { 'access-control-allow-origin': '*' },
      body: fakeWnj,
    })
  );
});

test('a connected bunker signs the user in, and keeps them signed in after a reload', async ({
  page,
}) => {
  await page.addInitScript(() => {
    if (window.top === window) localStorage.setItem('wnj:bunkerPointer', '{"bunker":"x"}');
  });
  await open(page);
  await expect.poll(() => loggedIn(page)).toBe(true);
  expect(await page.evaluate(() => window.nostr.getPublicKey())).toBe(PUBKEY);
  await open(page);
  await expect.poll(() => loggedIn(page)).toBe(true);
  expect((await page.evaluate(() => window.nostr.signEvent({ kind: 1 }))).sig).toBe('s');
  await page.evaluate(() => NostrBridge.logout());
  expect(await loggedIn(page)).toBe(false);
});

test('disconnecting the bunker signs the user out; reconnecting signs them in again', async ({
  page,
}) => {
  await page.goto(`${APP}/`);
  await setPointer(page);
  await open(page);
  await expect.poll(() => loggedIn(page)).toBe(true);
  // A reconnect removes the pointer and sets it again at once.
  await removePointer(page);
  await setPointer(page);
  await page.waitForTimeout(600);
  expect(await loggedIn(page)).toBe(true);
  await removePointer(page);
  await expect.poll(() => loggedIn(page)).toBe(false);
  await setPointer(page);
  await expect.poll(() => loggedIn(page)).toBe(true);
});

test("the bridge's hooks leave no items in storage, and old bridges' items are removed (#239)", async ({
  page,
}) => {
  await page.addInitScript(() => {
    if (window.top !== window) return;
    // What Firefox and Safari kept from older bridges.
    localStorage.setItem('setItem', '(key, value) => { if (key === WNJ_POINTER_KEY) x(); }');
    localStorage.setItem('removeItem', 'a site item of its own');
  });
  await page.goto(`${APP}/`);
  await setPointer(page);
  await open(page);
  await expect.poll(() => loggedIn(page)).toBe(true);
  await removePointer(page);
  await expect.poll(() => loggedIn(page)).toBe(false);
  const items = await page.evaluate(() => ({
    setItem: localStorage.getItem('setItem'),
    removeItem: localStorage.getItem('removeItem'),
    own: Array.from({ length: localStorage.length }, (_, i) => localStorage.key(i)).filter((k) =>
      ['setItem', 'removeItem'].includes(k)
    ),
  }));
  expect(items.setItem).toBeNull();
  expect(items.removeItem).toBe('a site item of its own');
  expect(items.own).toEqual(['removeItem']);
});
