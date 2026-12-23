// The panel of an extension user says why there is no "Add or manage identities"
// and how to use another account of the extension (#169).
import type { Page } from '@playwright/test';
import { BUNKER, bridgePage, expect, LOCAL_APP, test, waitForAuth } from './fixtures.js';

const FIRST = 'a1'.repeat(32);
const SECOND = 'b2'.repeat(32);

/** An extension with two accounts; `useAccount` switches, as its own window would. */
const extension = (first: string) => {
  const w = window as unknown as Record<string, unknown>;
  let pubkey = first;
  w.useAccount = (pk: string) => {
    pubkey = pk;
  };
  w.nostr = {
    getPublicKey: async () => pubkey,
    signEvent: async (e: object) => ({ ...e, pubkey }),
  };
};

const pubkeyOf = (page: Page) =>
  // biome-ignore lint/suspicious/noExplicitAny: the bridge's globals
  page.evaluate(() => (window as any).NostrBridge.getAuthState().pubkey);

for (const nostrOnly of [true, false])
  test(`says where the accounts are, and its steps work (nostrOnly: ${nostrOnly})`, async ({
    page,
    pages,
  }) => {
    await page.addInitScript(extension, FIRST);
    pages.set('/', bridgePage);
    await page.goto(`${LOCAL_APP}/`);
    await page.evaluate(
      ([o, n]) =>
        // biome-ignore lint/suspicious/noExplicitAny: the bridge's globals
        (window as any).NostrBridge.init({ bunkerOrigin: o, nostrOnly: n, signInUi: 'buttons' }),
      [BUNKER, nostrOnly] as const
    );
    await waitForAuth(page, true);
    expect(await pubkeyOf(page)).toBe(FIRST);
    const signer = page.frameLocator('#nostr-signer-iframe');
    await signer.getByRole('button', { name: /^Open Nostr profile/ }).click();
    await expect(signer.getByText('Your accounts are kept in your extension')).toBeVisible();
    await expect(signer.getByRole('button', { name: 'Add or manage identities' })).toHaveCount(0);

    // What the text says: switch there, log out here, sign in again.
    // biome-ignore lint/suspicious/noExplicitAny: the fake extension
    await page.evaluate((pk) => (window as any).useAccount(pk), SECOND);
    await signer.getByRole('button', { name: 'Log out', exact: true }).click();
    await expect.poll(() => pubkeyOf(page)).toBe(null);
    await signer.getByRole('button', { name: /Sign in/ }).click();
    const viaExtension = signer.getByRole('button', { name: /extension/i });
    await expect(async () => {
      if ((await pubkeyOf(page)) === SECOND) return;
      await viaExtension.click({ timeout: 500 }).catch(() => {});
      expect(await pubkeyOf(page)).toBe(SECOND);
    }).toPass({ timeout: 10000 });
  });
