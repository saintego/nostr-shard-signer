// A site with a long name (#228): a named nsite's host is 50+ characters with
// no break points. Nothing the signer shows runs past its card or window.
import { devices } from '@playwright/test';
import { expect, panelReady, SECURE_BUNKER, test } from './fixtures.js';

const { defaultBrowserType: _, ...pixel } = devices['Pixel 7'];
// 360 px: a common Android width, narrower than the Pixel 7's.
test.use({
  ...pixel,
  viewport: { width: 360, height: 780 },
  signerBuild: 'dist-fake',
  fakeRelays: true,
});

const HOST = '1g1bhdpka95dvsikyom4cacqoe5ddyakr8r3i9f9e9pt86kzq3pr-493.nsite.lol';
const appPage = `<!doctype html><html><head>
<meta name="viewport" content="width=device-width, initial-scale=1">
<script src="${SECURE_BUNKER}/nostr-bridge.js"></script>
</head><body><p>App</p></body></html>`;

/**
 * Elements past the document's width, or whose text runs out of them (text
 * doesn't widen its box); text cut with an ellipsis on purpose doesn't count.
 */
const overflowing = (target) =>
  target.evaluate(() => {
    const width = document.documentElement.clientWidth;
    return [...document.querySelectorAll('body *')]
      .filter(
        (el) =>
          el.getBoundingClientRect().right > width + 1 ||
          (el.scrollWidth > el.clientWidth + 1 &&
            getComputedStyle(el).textOverflow !== 'ellipsis' &&
            getComputedStyle(el).overflowX === 'visible')
      )
      .map((el) => `${el.tagName.toLowerCase()}.${el.className}`);
  });

test("a long site name wraps in the widget and is cut in the window's chip", async ({
  page,
  context,
}) => {
  await context.route(`https://${HOST}/**`, (route) =>
    route.fulfill({ contentType: 'text/html', body: appPage })
  );
  await page.goto(`https://${HOST}/`);
  await page.evaluate((bunkerOrigin) => NostrBridge.init({ bunkerOrigin }), SECURE_BUNKER);
  const signer = page.frameLocator('#nostr-signer-iframe');
  await signer.getByRole('button', { name: 'Sign in' }).click();
  await signer
    .getByRole('dialog', { name: 'Web3Auth sign-in' })
    .getByRole('button', { name: 'Fake google' })
    .click();
  // "One more step" names the site twice. Clicked until it shows: the card animates in.
  await expect(signer.getByText('No account uses this Google sign-in yet')).toBeVisible();
  await expect(async () => {
    await signer
      .getByRole('button', { name: 'I made one with another sign-in' })
      .click({ timeout: 1000 });
    await expect(signer.getByText('One more step')).toBeVisible({ timeout: 1000 });
  }).toPass({ timeout: 10000 });
  const frame = page.frames().find((f) => f.url().includes('signer.html'));
  // Polled: the widget animates to its size.
  await expect.poll(() => overflowing(frame)).toEqual([]);
  await test
    .info()
    .attach('one more step', { body: await page.screenshot(), contentType: 'image/png' });
  await signer.getByRole('button', { name: 'Cancel' }).click();
  await signer.getByRole('button', { name: 'Sign in' }).click();
  await signer
    .getByRole('dialog', { name: 'Web3Auth sign-in' })
    .getByRole('button', { name: 'Fake google' })
    .click();
  await signer.getByRole('button', { name: 'Create a new account' }).click();
  await signer.getByRole('button', { name: 'Continue' }).click();
  await expect
    .poll(() => page.evaluate(() => window.nostr.getPublicKey().catch(() => null)), {
      timeout: 15000,
    })
    .not.toBeNull();
  await expect(async () => {
    if (!(await signer.getByRole('tab', { name: 'Accounts' }).isVisible()))
      await signer.getByRole('button', { name: 'Open Nostr profile' }).click({ timeout: 1000 });
    await expect(signer.getByRole('tab', { name: 'Accounts' })).toBeVisible({ timeout: 1000 });
  }).toPass({ timeout: 15000 });
  await expect.poll(() => overflowing(frame)).toEqual([]);
  await panelReady(page);

  // The sign-in window: "For <site>" is cut, the explanation wraps.
  const opened = page.waitForEvent('popup');
  await signer.getByRole('button', { name: 'Add or manage identities' }).click();
  const win = await opened;
  const chip = win.locator('.global-site');
  await expect(chip).toBeVisible();
  await expect(chip).toHaveAttribute('title', HOST);
  await expect.poll(() => overflowing(win)).toEqual([]);
  await test.info().attach('window', { body: await win.screenshot(), contentType: 'image/png' });
});
