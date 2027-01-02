// The pinned window.nostr.js itself (#326): its hash, that only the widget's
// button shows, also where another element with a shadow root comes first in
// <body> (Next.js, #331), and what its panel offers.
import type { Page } from '@playwright/test';
import { APP, BUNKER, expect, test } from './fixtures.js';
import { serveWindowNostrJs } from './realWindowNostrJs.ts';

const page_ = (body: string) =>
  `<!doctype html><html><head><script src="${BUNKER}/nostr-bridge.js"></script></head><body>${body}</body></html>`;
const ANNOUNCER = `<next-route-announcer></next-route-announcer><script>
  document.querySelector('next-route-announcer').attachShadow({ mode: 'open' }).innerHTML = '<p></p>';
</script>`;

// biome-ignore lint/suspicious/noExplicitAny: the page's globals
type Win = any;
const init = (page: Page) =>
  page.evaluate(
    (bunkerOrigin) => (window as Win).NostrBridge.init({ bunkerOrigin, nostrOnly: true }),
    BUNKER
  );

test.beforeEach(async ({ context, pages }) => {
  await serveWindowNostrJs(context);
  pages.set('/', page_(''));
  pages.set('/next', page_(ANNOUNCER));
});

for (const path of ['/', '/next'])
  test(`${path}: no button of its own, and its panel opens from the widget`, async ({ page }) => {
    await page.goto(`${APP}${path}`);
    await init(page);
    const signer = page.frameLocator('#nostr-signer-iframe');
    await expect(signer.getByRole('button', { name: 'Sign in' })).toBeVisible();
    await expect(page.locator('#nostr-bridge-wnj-fix')).toHaveCount(1);
    await expect(page.locator('#wnj')).toHaveCount(1);
    await expect(page.getByText('Connect with Nostr')).toHaveCount(0);

    await signer.getByRole('button', { name: 'Sign in' }).click();
    await expect(page.getByPlaceholder('bunker://... or nsec1...')).toBeVisible();
    await expect(page.getByAltText('Nostr Connect QR Code')).toBeVisible();
    // Its own sign-ups would give the user another key than the widget's (#326).
    await expect(page.getByText('Login with Google')).toBeHidden();
    await expect(page.getByText('Generate identity')).toBeHidden();
  });

test('/next: signed in, its button stays hidden', async ({ page }) => {
  await page.goto(`${APP}/next`);
  await page.evaluate(() =>
    localStorage.setItem(
      'wnj:bunkerPointer',
      'nsec1vl029mgpspedva04g90vltkh6fvh240zqtv9k0t9af8935ke9laqsnlfe5'
    )
  );
  await init(page);
  await expect
    .poll(() => page.evaluate(() => (window as Win).NostrBridge.getAuthState().loggedIn))
    .toBe(true);
  const pill = page.locator('.draggable > div');
  await expect(pill).toHaveCount(1);
  await expect(pill).toBeHidden();
  expect(
    await page.evaluate(() =>
      (window as Win).nostr
        .signEvent({ kind: 1, created_at: 1, tags: [], content: 'x' })
        .then((e: { sig: string }) => e.sig.length)
    )
  ).toBe(128);
});
