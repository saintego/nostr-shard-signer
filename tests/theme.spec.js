// Light or dark (#168): the page's theme option, the system setting, and
// NostrBridge.setTheme(); the widget's document keeps color-scheme normal so
// Chrome paints no backdrop behind it. Screenshots of the main views in dark
// are attached to the results.
import { devices } from '@playwright/test';
import { expect, SECURE_BUNKER, SECURE_SIGNER_ORIGIN, test } from './fixtures.js';

const { defaultBrowserType: _, ...pixel } = devices['Pixel 7'];
test.use({ ...pixel, signerBuild: 'dist-fake', fakeRelays: true });

const appPage = `<!doctype html><html><head>
<meta name="viewport" content="width=device-width, initial-scale=1">
<script src="${SECURE_BUNKER}/nostr-bridge.js"></script>
</head><body style="background:#111"><p style="color:#eee">App</p></body></html>`;

async function openApp(page, pages, options = {}) {
  pages.set('signer:/app', appPage);
  await page.goto(`${SECURE_SIGNER_ORIGIN}/app`);
  await page.evaluate(
    ([bunkerOrigin, options]) => NostrBridge.init({ bunkerOrigin, ...options }),
    [SECURE_BUNKER, options]
  );
  return page.frameLocator('#nostr-signer-iframe');
}

const signerRoot = (page) =>
  page
    .frames()
    .find((f) => f.url().includes('signer.html'))
    ?.evaluate(() => ({
      dark: document.documentElement.classList.contains('dark'),
      scheme: getComputedStyle(document.documentElement).colorScheme,
    }));

async function snap(page, name) {
  const body = await page.screenshot({ path: test.info().outputPath(`${name}.png`) });
  await test.info().attach(name, { body, contentType: 'image/png' });
}

test('theme: "dark" from the page; setTheme switches; the frame keeps color-scheme normal', async ({
  page,
  pages,
}) => {
  const signer = await openApp(page, pages, { theme: 'dark' });
  await expect(signer.getByRole('button', { name: 'Sign in' })).toBeVisible();
  expect(
    new URL(await page.locator('#nostr-signer-iframe').getAttribute('src')).searchParams.get(
      'theme'
    )
  ).toBe('dark');
  await expect.poll(() => signerRoot(page)).toEqual({ dark: true, scheme: 'normal' });
  expect(
    await page.locator('#nostr-signer-iframe').evaluate((el) => getComputedStyle(el).colorScheme)
  ).toBe('normal');
  await page.evaluate(() => NostrBridge.setTheme('light'));
  await expect.poll(() => signerRoot(page)).toEqual({ dark: false, scheme: 'normal' });
  await page.evaluate(() => NostrBridge.setTheme('dark'));
  await expect.poll(() => signerRoot(page)).toEqual({ dark: true, scheme: 'normal' });
  await expect(page.evaluate(() => NostrBridge.setTheme('blue'))).rejects.toThrow(/theme must be/);
});

test('a theme set while the signer is still loading is applied (#244)', async ({
  page,
  pages,
  context,
}) => {
  await context.route(`${SECURE_BUNKER}/signer.html*`, async (route) => {
    await new Promise((r) => setTimeout(r, 1500));
    await route.fallback();
  });
  await openApp(page, pages, { theme: 'dark' });
  await page.locator('#nostr-signer-iframe').waitFor({ state: 'attached' });
  await page.evaluate(() => NostrBridge.setTheme('light'));
  await expect(
    page.frameLocator('#nostr-signer-iframe').getByRole('button', { name: 'Sign in' })
  ).toBeVisible();
  await expect.poll(() => signerRoot(page)).toEqual({ dark: false, scheme: 'normal' });
});

test('an open sign-in panel: told about theme changes; the shadow fits the sheet (#248)', async ({
  page,
  pages,
}) => {
  const signer = await openApp(page, pages, { theme: 'dark' });
  await signer.getByRole('button', { name: 'Sign in' }).click();
  const sheet = signer.getByRole('dialog', { name: 'Web3Auth sign-in' });
  await expect(sheet).toBeVisible();

  // Web3Auth's "auto" listens to this query; in the widget it answers with the page's theme.
  const frame = page.frames().find((f) => f.url().includes('signer.html'));
  await frame.evaluate(() => {
    const query = matchMedia('(prefers-color-scheme: dark)');
    window.heard = [query.matches];
    query.addEventListener('change', () => window.heard.push(query.matches));
  });
  await page.evaluate(() => NostrBridge.setTheme('light'));
  await expect.poll(() => frame.evaluate(() => window.heard)).toEqual([true, false]);

  // A smaller page of the panel: the frame keeps its height (#212), the shadow follows the sheet.
  const sizes = () =>
    page.evaluate(() => {
      const box = document.getElementById('nostr-signer-iframe').parentElement;
      return {
        frame: box.offsetHeight,
        shadow: Math.round(Number.parseFloat(getComputedStyle(box, '::before').height)),
      };
    });
  // Settled: the same size twice, with the shadow around all of it (the container animates).
  let before = await sizes();
  await expect(async () => {
    const last = before;
    await page.waitForTimeout(400);
    before = await sizes();
    expect(before).toEqual(last);
    expect(before.shadow).toBe(before.frame);
    expect(before.frame).toBeGreaterThan(400);
  }).toPass({ timeout: 10000 });
  await sheet.evaluate((el) => {
    el.style.height = '300px';
  });
  await expect.poll(sizes).toEqual({ frame: before.frame, shadow: before.shadow - 120 });
});

test('a theme change while signed in asks the user nothing', async ({ page, pages }) => {
  const signer = await openApp(page, pages); // auto: follows the system
  await signer.getByRole('button', { name: 'Sign in' }).click();
  await signer.getByRole('button', { name: 'Fake google' }).click();
  await signer.getByRole('button', { name: 'Create a new account' }).click();
  await signer.getByRole('button', { name: 'Continue' }).click();
  const avatar = signer.getByRole('button', { name: 'Open Nostr profile' });
  await expect(avatar).toBeVisible({ timeout: 15000 });
  const changes = [
    ['the system', () => page.emulateMedia({ colorScheme: 'dark' }), true],
    ['setTheme()', () => page.evaluate(() => NostrBridge.setTheme('light')), false],
  ];
  for (const [by, change, dark] of changes) {
    await change();
    await expect.poll(async () => (await signerRoot(page)).dark).toBe(dark);
    await page.waitForTimeout(500); // a prompt would have replaced the avatar by now
    await expect(signer.getByText('Approve request?'), by).toHaveCount(0);
    await expect(avatar, by).toBeVisible();
  }
});

test.describe('the system in dark mode', () => {
  test.use({ colorScheme: 'dark' });

  test('auto follows it; the signer windows follow it; screenshots of the main views', async ({
    page,
    pages,
  }) => {
    const signer = await openApp(page, pages);
    await expect.poll(() => signerRoot(page)).toEqual({ dark: true, scheme: 'normal' });
    await snap(page, '1 sign-in button');
    await signer.getByRole('button', { name: 'Sign in' }).click();
    const panel = signer.getByRole('dialog', { name: 'Web3Auth sign-in' });
    await expect(panel).toBeVisible();
    await snap(page, '2 panel');
    await panel.getByRole('button', { name: 'Fake google' }).click();
    await expect(signer.getByText('No account uses this Google sign-in yet')).toBeVisible();
    await snap(page, '3 no account yet');
    await signer.getByRole('button', { name: 'Create a new account' }).click();
    await expect(signer.getByText('Your Nostr account is ready')).toBeVisible();
    await snap(page, '4 account ready');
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
    await snap(page, '5 account tab');
    // Fields without colours of their own get the theme's, not the browser's white.
    await signer.getByRole('tab', { name: 'Profile' }).click();
    const nameField = signer.locator('#pm-name');
    await expect(nameField).toBeVisible();
    expect(await nameField.evaluate((el) => getComputedStyle(el).backgroundColor)).not.toBe(
      'rgb(255, 255, 255)'
    );
    await snap(page, '5b profile tab');
    // Text without a colour of its own gets the theme's, not the browser's black.
    await signer.getByRole('tab', { name: 'Keys' }).click();
    const npub = signer.locator('.key-display').first();
    await expect(npub).toBeVisible();
    expect(await npub.evaluate((el) => getComputedStyle(el).color)).not.toBe('rgb(0, 0, 0)');
    await snap(page, '5c keys tab');
    await signer.getByRole('tab', { name: 'Settings' }).click();
    await snap(page, '6 settings tab');
    // The sign-in window, top-level on the signer's origin, follows the system.
    const opened = page.waitForEvent('popup');
    await signer.getByRole('tab', { name: 'Accounts' }).click();
    await signer.getByRole('button', { name: 'Add or manage identities' }).click();
    const win = await opened;
    await expect
      .poll(() => win.evaluate(() => document.documentElement.classList.contains('dark')))
      .toBe(true);
    await win.getByRole('button', { name: 'Fake google' }).click();
    await expect(win.getByRole('heading', { name: 'Identities on signer.test' })).toBeVisible({
      timeout: 20000,
    });
    await snap(win, '7 sign-in window: manage');
  });
});
