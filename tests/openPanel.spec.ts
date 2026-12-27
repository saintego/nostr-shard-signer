// NostrBridge.openPanel() (#221): the page leads back to the widget's panel,
// never over a question or a window, and can't put its buttons under a click.
import { readFileSync } from 'node:fs';
import type { FrameLocator, Page } from '@playwright/test';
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
const openPanel = (page: Page, ...args: unknown[]) =>
  // biome-ignore lint/suspicious/noExplicitAny: the bridge's globals
  page.evaluate((a) => (window as any).NostrBridge.openPanel(...a), args);
const loggedIn = (page: Page) =>
  // biome-ignore lint/suspicious/noExplicitAny: the bridge's globals
  page.evaluate(() => (window as any).NostrBridge.getAuthState().loggedIn);
const panel = (signer: FrameLocator) => signer.locator('#view-profile');
const logOut = (signer: FrameLocator) =>
  signer.getByRole('button', { name: 'Log out', exact: true });

test.describe('signed in with the signer', () => {
  test.skip(!SHARED_SIGN_IN, 'needs shared sign-in in the build');

  test('opens at the first tab, whatever the page passes; More and back', async ({
    context,
    page,
    pages,
  }) => {
    const signer = await signInShared({ context, page, pages }, userKey, { appSettings: true });
    await openPanel(page, 'settings', { tab: 'settings' });
    await expect(signer.getByRole('tab', { name: 'Accounts' })).toHaveAttribute(
      'aria-selected',
      'true'
    );
    await expect(panel(signer)).toHaveAttribute('data-clickable', 'true');
    await signer.getByRole('button', { name: 'More' }).click();
    await expect(page.locator('#nostr-signer-container')).toHaveCSS('width', '48px');
    await openPanel(page);
    await expect(panel(signer)).toBeVisible();
  });

  test('a click as the panel opens does nothing; a later one does', async ({
    context,
    page,
    pages,
  }) => {
    const signer = await signInShared({ context, page, pages }, userKey);
    await openPanel(page);
    await expect(panel(signer)).toBeVisible();
    // Every kind of button, not only the guarded ones: a tab, and Log out.
    const early = await panel(signer).evaluate((el) => {
      const tab = [...el.querySelectorAll<HTMLElement>('[role="tab"]')].find(
        (t) => t.textContent === 'Settings'
      );
      const state = el.getAttribute('data-clickable');
      tab?.click();
      el.querySelector<HTMLElement>('.logout-actions button')?.click();
      return state;
    });
    expect(early).toBe('false');
    await expect(panel(signer)).toHaveAttribute('data-clickable', 'true');
    await expect(signer.getByRole('tab', { name: 'Accounts' })).toHaveAttribute(
      'aria-selected',
      'true'
    );
    expect(await loggedIn(page)).toBe(true);
    await logOut(signer).click();
    await expect.poll(() => loggedIn(page)).toBe(false);
  });

  test('Log out and Allow / Ask / Deny need to be seen', async ({ context, page, pages }) => {
    const signer = await signInShared({ context, page, pages }, userKey);
    await openPanel(page);
    await logOut(signer).scrollIntoViewIfNeeded(); // it arms once it can be seen
    await expect(logOut(signer)).toBeEnabled({ timeout: 4000 });
    const fade = (opacity: string) =>
      page.locator('#nostr-signer-iframe').evaluate((el, o) => {
        el.style.opacity = o;
      }, opacity);
    await fade('0.01');
    await expect(logOut(signer)).toBeDisabled();
    await fade('');
    await expect(logOut(signer)).toBeEnabled({ timeout: 4000 });
    await signer.getByRole('tab', { name: 'Settings' }).click();
    const deny = signer
      .locator('[data-group="posting"]')
      .getByRole('group', { name: 'Posting' })
      .getByRole('button', { name: 'Deny' });
    await deny.scrollIntoViewIfNeeded();
    await expect(deny).toBeEnabled({ timeout: 4000 });
    await fade('0.01');
    await expect(deny).toBeDisabled();
    await fade('');
    // Armed first: click() scrolls while it retries, and that restarts the delay.
    await expect(deny).toBeEnabled({ timeout: 4000 });
    await deny.click();
    await expect(deny).toHaveAttribute('aria-pressed', 'true');
  });

  test("the user's own click: no wait for the panel, but its buttons are guarded too (#323)", async ({
    context,
    page,
    pages,
  }) => {
    const signer = await signInShared({ context, page, pages }, userKey);
    await openPanel(page);
    await expect(panel(signer)).toHaveAttribute('data-clickable', 'true');
    await signer.getByRole('button', { name: 'Close' }).click();
    await signer.getByRole('button', { name: /^Open Nostr profile/ }).click();
    await expect(panel(signer)).toHaveAttribute('data-clickable', 'true', { timeout: 100 });
    // The page can make the frame transparent under the user's click: Log out still waits.
    await expect(logOut(signer)).toHaveAttribute('data-armed', 'false');
    await expect(logOut(signer)).toHaveAttribute('data-armed', 'true', { timeout: 4000 });
  });

  test("ignored while one of the signer's windows is open", async ({ context, page, pages }) => {
    const signer = await signInShared({ context, page, pages }, userKey);
    await signer.getByRole('button', { name: /^Open Nostr profile/ }).click();
    await panelReady(page);
    const opened = page.waitForEvent('popup');
    await signer.getByRole('button', { name: 'Back up your account' }).click();
    const popup = await opened;
    await signer.getByRole('button', { name: 'Close' }).click();
    await openPanel(page);
    await page.waitForTimeout(500);
    await expect(panel(signer)).toHaveCount(0);
    await popup.close();
    await expect(async () => {
      await openPanel(page);
      await expect(panel(signer)).toBeVisible({ timeout: 500 });
    }).toPass();
  });
});

test.describe('signed in with an extension', () => {
  test.withExtension();

  const start = async (page: Page, pages: Map<string, string>) => {
    pages.set('/', bridgePage);
    await page.goto(`${LOCAL_APP}/`);
    await page.evaluate(
      // biome-ignore lint/suspicious/noExplicitAny: the bridge's globals
      (bunkerOrigin) => (window as any).NostrBridge.init({ bunkerOrigin }),
      BUNKER
    );
    await waitForAuth(page, true);
    return page.frameLocator('#nostr-signer-iframe');
  };

  test('opens too, but never over a question', async ({ page, pages }) => {
    const signer = await start(page, pages);
    await expect(page.locator('#nostr-signer-container')).toHaveCSS('width', '48px');
    await openPanel(page);
    await expect(panel(signer)).toBeVisible();
    await expect(panel(signer)).toHaveAttribute('data-clickable', 'true');
    await signer.getByRole('button', { name: 'Close' }).click();
    await expect(panel(signer)).toHaveCount(0);
    // The question and openPanel() in one go, in both orders.
    await page.evaluate(() => {
      // biome-ignore lint/suspicious/noExplicitAny: the bridge's globals
      const w = window as any;
      w.nostr.evolustr.getWrapKey().catch(() => {});
      for (let i = 0; i < 20; i++) setTimeout(() => w.NostrBridge.openPanel(), i * 25);
    });
    const question = signer.locator('#view-confirm').or(signer.locator('#review-request'));
    await expect(question.first()).toBeVisible();
    await page.waitForTimeout(700);
    await openPanel(page);
    await page.waitForTimeout(300);
    await expect(question.first()).toBeVisible();
    await expect(panel(signer)).toHaveCount(0);
  });

  test('the example page: More, and back with its Accounts button', async ({ page, pages }) => {
    pages.set(
      '/',
      readFileSync(new URL('../examples/minimal.html', import.meta.url), 'utf8')
        .replace('"https://signer.shardsigner.com/nostr-bridge.js"', `"${BUNKER}/nostr-bridge.js"`)
        .replace(/import \{ SimplePool.*/, '')
        .replace('NostrBridge.init({', `NostrBridge.init({ bunkerOrigin: "${BUNKER}",`)
    );
    await page.goto(`${LOCAL_APP}/`);
    const signer = page.frameLocator('#nostr-signer-iframe');
    await signer.getByRole('button', { name: /^Open Nostr profile/ }).click();
    await panelReady(page);
    await signer.getByRole('button', { name: 'More' }).click();
    await expect(page.getByRole('heading', { name: 'App settings' })).toBeVisible();
    await page.getByRole('button', { name: 'Accounts' }).click();
    await expect(page.getByRole('heading', { name: 'App settings' })).toBeHidden();
    await expect(panel(signer)).toBeVisible();
    await logOut(signer).scrollIntoViewIfNeeded();
    await expect(logOut(signer)).toBeEnabled({ timeout: 4000 });
  });
});

test('signed out, it opens the sign-in, as login() does', async ({ page, pages }) => {
  pages.set('/', bridgePage);
  await page.goto(`${LOCAL_APP}/`);
  await page.evaluate(
    // biome-ignore lint/suspicious/noExplicitAny: the bridge's globals
    (o) => (window as any).NostrBridge.init({ bunkerOrigin: o, signInUi: 'buttons' }),
    BUNKER
  );
  const signer = page.frameLocator('#nostr-signer-iframe');
  await expect(signer.getByRole('button', { name: 'Sign in' })).toBeVisible();
  await openPanel(page);
  await expect(page.locator('#nostr-signer-container')).not.toHaveCSS('height', '56px');
  await expect(panel(signer)).toHaveCount(0);
});
