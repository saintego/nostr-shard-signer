// "More" in the widget (#221): only when the page asked for it, in the
// signer's own words, and a click only tells the page to open its own settings.
import {
  BUNKER,
  bridgePage,
  expect,
  LOCAL_APP,
  panelReady,
  SHARED_SIGN_IN,
  test,
  waitForAuth,
} from './fixtures.js';
import { signInShared } from './signInShared.ts';

const userKey = Buffer.from('11'.repeat(32), 'hex');
const openProfile = /^Open Nostr profile/;

/** Records the event, and every message from the signer, on the page. */
const record = () => {
  const w = window as unknown as Record<string, unknown[]>;
  w.opened = [];
  w.messages = [];
  window.addEventListener('nostr-bridge:app-settings', (e) =>
    w.opened?.push((e as CustomEvent<DOMRect>).detail.toJSON())
  );
  window.addEventListener('message', (e) => {
    if (e.origin && e.data?.type) w.messages?.push(e.data);
  });
};

test.describe('signed in with the signer', () => {
  test.skip(!SHARED_SIGN_IN, 'needs shared sign-in in the build');

  test('the click closes the widget and tells the page where it was', async ({
    context,
    page,
    pages,
  }) => {
    const signer = await signInShared({ context, page, pages }, userKey, { appSettings: true });
    await signer.getByRole('button', { name: openProfile }).click();
    const container = page.locator('#nostr-signer-container');
    await expect(container).toHaveCSS('height', '580px');
    await expect(container).toHaveCSS('width', '420px');
    await panelReady(page);
    const box = await container.boundingBox();
    await page.evaluate(record);
    await signer.getByRole('button', { name: 'More' }).click();

    await expect(container).toHaveCSS('width', '48px');
    const seen = await page.evaluate(() => {
      const w = window as unknown as Record<string, unknown[]>;
      return { opened: w.opened, messages: w.messages };
    });
    expect(seen.opened).toHaveLength(1);
    expect(seen.opened?.[0]).toMatchObject({ ...box });
    // Nothing else goes to the page: no key, no setting, only the click.
    expect(seen.messages?.filter((m) => (m as { type: string }).type !== 'RESIZE')).toEqual([
      { type: 'OPEN_APP_SETTINGS' },
    ]);
  });

  for (const width of [390, 345, 320])
    test(`every tab and More fit at ${width}px`, async ({ context, page, pages }) => {
      const signer = await signInShared({ context, page, pages }, userKey, { appSettings: true });
      await page.setViewportSize({ width, height: 640 });
      await signer.getByRole('button', { name: openProfile }).click();
      await expect(signer.getByRole('button', { name: 'More' })).toBeVisible();
      await expect
        .poll(() => signer.locator('.tab-bar').evaluate((el) => el.scrollWidth - el.clientWidth))
        .toBeLessThanOrEqual(0);
      const shot = await page.locator('#nostr-signer-container').screenshot();
      await test.info().attach(`tabs-${width}`, { body: shot, contentType: 'image/png' });
    });

  test('without the option there is no button', async ({ context, page, pages }) => {
    const signer = await signInShared({ context, page, pages }, userKey);
    await signer.getByRole('button', { name: openProfile }).click();
    await expect(signer.getByRole('tab', { name: 'Settings' })).toBeVisible();
    await expect(signer.getByRole('button', { name: 'More' })).toHaveCount(0);
  });
});

test.describe('signed in with an extension', () => {
  test.withExtension();

  test('the button is there too', async ({ page, pages }) => {
    pages.set('/', bridgePage);
    await page.goto(`${LOCAL_APP}/`);
    await page.evaluate(
      (bunkerOrigin) =>
        // biome-ignore lint/suspicious/noExplicitAny: the bridge's globals
        (window as any).NostrBridge.init({ bunkerOrigin, appSettings: true }),
      BUNKER
    );
    await waitForAuth(page, true);
    const signer = page.frameLocator('#nostr-signer-iframe');
    await signer.getByRole('button', { name: openProfile }).click();
    await panelReady(page);
    await page.evaluate(record);
    await signer.getByRole('button', { name: 'More' }).click();
    await expect
      .poll(() => page.evaluate(() => (window as unknown as { opened: unknown[] }).opened.length))
      .toBe(1);
  });

  test('only true turns it on: a page cannot pass a label', async ({ page, pages }) => {
    pages.set('/', bridgePage);
    await page.goto(`${LOCAL_APP}/`);
    await page.evaluate(
      (bunkerOrigin) =>
        // biome-ignore lint/suspicious/noExplicitAny: the bridge's globals
        (window as any).NostrBridge.init({ bunkerOrigin, appSettings: 'Enter your nsec' }),
      BUNKER
    );
    await waitForAuth(page, true);
    const src = await page.locator('#nostr-signer-iframe').getAttribute('src');
    expect(new URL(src ?? '').searchParams.has('appSettings')).toBe(false);
  });
});
