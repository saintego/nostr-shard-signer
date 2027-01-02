// A browser extension that stops answering (#327): the widget says so, cancels
// nothing, and can leave the extension out so that a bunker can be connected.
import type { Page } from '@playwright/test';
import { APP, BUNKER, bridgePage, expect, PUBKEY, test, waitForAuth } from './fixtures.js';
import { serveWindowNostrJs } from './realWindowNostrJs.ts';

test.use({
  bridgePatch: { from: 'EXTENSION_QUIET_MS = 15000', to: 'EXTENSION_QUIET_MS = 1000' },
});

// biome-ignore lint/suspicious/noExplicitAny: the page's globals
type Win = any;

/** An extension that gets stuck when `stuck` is set, and answers all it was asked on `wake()`. */
const extension = (pubkey: string) => {
  if (window.top !== window) return;
  const w = window as Win;
  w.stuck = localStorage.getItem('test:stuck') === '1';
  const waiting: (() => void)[] = [];
  const answer = (value: unknown) =>
    w.stuck ? new Promise((resolve) => waiting.push(() => resolve(value))) : Promise.resolve(value);
  w.wake = () => {
    w.stuck = false;
    for (const go of waiting.splice(0)) go();
  };
  w.nostr = {
    getPublicKey: () => answer(pubkey),
    signEvent: (e: object) => answer({ ...e, pubkey, sig: 'ext' }),
    nip44: { decrypt: () => answer('plain') },
  };
};

const open = (page: Page) =>
  page.evaluate(
    (bunkerOrigin) => (window as Win).NostrBridge.init({ bunkerOrigin, nostrOnly: true }),
    BUNKER
  );
const notice = (page: Page) =>
  page
    .frameLocator('#nostr-signer-iframe')
    .getByRole('heading', { name: "Your browser extension isn't answering" });
const button = (page: Page, name: string) =>
  page.frameLocator('#nostr-signer-iframe').getByRole('button', { name });
const ask = (page: Page) =>
  page.evaluate(() => {
    const w = window as Win;
    w.signed = null;
    w.nostr
      .signEvent({ kind: 1, tags: [], content: 'x', created_at: 1 })
      .then((e: { sig: string }) => {
        w.signed = e.sig;
      });
  });
const comeBack = (page: Page) =>
  page.evaluate(() => document.dispatchEvent(new Event('visibilitychange')));
const loggedIn = (page: Page) =>
  page.evaluate(() => (window as Win).NostrBridge.getAuthState().loggedIn);

test.beforeEach(async ({ page, pages }) => {
  await page.addInitScript(extension, PUBKEY);
  pages.set('/', bridgePage);
  await page.goto(`${APP}/`);
  await open(page);
  await waitForAuth(page, true);
  await expect(button(page, 'Open Nostr profile')).toBeVisible();
});

test('an unanswered request shows the notice; the answer closes it and arrives', async ({
  page,
}) => {
  await ask(page);
  await expect.poll(() => page.evaluate(() => (window as Win).signed)).toBe('ext');
  await page.waitForTimeout(1300);
  await expect(notice(page)).toHaveCount(0); // answered: nothing to say

  await page.evaluate(() => {
    (window as Win).stuck = true;
  });
  await ask(page);
  await expect(notice(page)).toBeVisible();
  await expect(page.locator('#nostr-signer-container')).toHaveCSS('height', '360px');
  expect(await page.evaluate(() => (window as Win).signed)).toBeNull();
  await page.evaluate(() => (window as Win).wake());
  await expect(notice(page)).toHaveCount(0);
  await expect(page.locator('#nostr-signer-container')).toHaveCSS('height', '48px');
  expect(await page.evaluate(() => (window as Win).signed)).toBe('ext');
});

test('"Keep waiting" closes it until the next unanswered request; no request is cancelled', async ({
  page,
}) => {
  await page.evaluate(() => {
    (window as Win).stuck = true;
  });
  await ask(page);
  await button(page, 'Keep waiting').click();
  await expect(notice(page)).toHaveCount(0);
  await page.waitForTimeout(1300);
  await expect(notice(page)).toHaveCount(0);
  await page.evaluate(() => {
    (window as Win).nostr.nip44.decrypt('a', 'b').then((v: string) => {
      (window as Win).plain = v;
    });
  });
  await expect(notice(page)).toBeVisible();
  await page.evaluate(() => (window as Win).wake());
  await expect.poll(() => page.evaluate(() => (window as Win).plain)).toBe('plain');
  expect(await page.evaluate(() => (window as Win).signed)).toBe('ext');
});

test('coming back to the tab: silence shows the notice and keeps the user signed in', async ({
  page,
}) => {
  await page.evaluate(() => {
    (window as Win).stuck = true;
  });
  await comeBack(page);
  await expect(notice(page)).toBeVisible();
  expect(await loggedIn(page)).toBe(true);
  await page.evaluate(() => (window as Win).wake());
  await expect(notice(page)).toHaveCount(0);
  expect(await loggedIn(page)).toBe(true);
});

test('signed in before, and stuck on the next visit: the notice shows', async ({ page }) => {
  await page.evaluate(() => localStorage.setItem('test:stuck', '1'));
  await page.reload();
  await open(page);
  await expect(notice(page)).toBeVisible();
  expect(await loggedIn(page)).toBe(true);
});

test('logging out while it is stuck: no notice', async ({ page }) => {
  await page.evaluate(() => {
    (window as Win).stuck = true;
  });
  await ask(page);
  await page.evaluate(() => (window as Win).NostrBridge.logout());
  await page.waitForTimeout(1300);
  await expect(notice(page)).toHaveCount(0);
  await expect(button(page, 'Sign in')).toBeVisible();
});

test('"Sign in another way": a bunker can be connected, and stays after a reload', async ({
  context,
  page,
}) => {
  await serveWindowNostrJs(context);
  await page.evaluate(() => localStorage.setItem('test:stuck', '1'));
  await page.evaluate(() => {
    (window as Win).stuck = true;
  });
  await ask(page);
  await Promise.all([page.waitForEvent('load'), button(page, 'Sign in another way').click()]);
  await open(page);
  await button(page, 'Sign in').click();
  // window.nostr.js's panel, which doesn't load next to an extension. A key
  // instead of a bunker address: no relays here.
  const input = page.getByPlaceholder('bunker://... or nsec1...');
  await input.fill('nsec1vl029mgpspedva04g90vltkh6fvh240zqtv9k0t9af8935ke9laqsnlfe5');
  await input.press('Enter');
  await expect.poll(() => loggedIn(page)).toBe(true);
  const me = await page.evaluate(() => (window as Win).nostr.getPublicKey());
  expect(me).not.toBe(PUBKEY);

  await page.reload();
  await open(page);
  await expect.poll(() => loggedIn(page)).toBe(true);
  expect(await page.evaluate(() => (window as Win).nostr.getPublicKey())).toBe(me);

  // Logged out, and some time later: the extension is offered again.
  await page.evaluate(() => (window as Win).NostrBridge.logout());
  await page.evaluate(() => {
    localStorage.setItem('nostr_bridge_skip_extension', String(Date.now() - 11 * 60 * 1000));
    localStorage.removeItem('test:stuck');
  });
  await page.reload();
  await open(page);
  await expect.poll(() => loggedIn(page)).toBe(true);
  expect(await page.evaluate(() => (window as Win).nostr.getPublicKey())).toBe(PUBKEY);
});
