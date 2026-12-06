// Signs in to the widget on a test page with shared sign-in, as the account of `secretKey`.
import type { BrowserContext, FrameLocator, Page } from '@playwright/test';
import { getPublicKey } from 'nostr-tools/pure';
import { bridgePage, expect, LOCAL_APP, SECURE_BUNKER } from './fixtures.js';

interface Fixtures {
  readonly context: BrowserContext;
  readonly page: Page;
  readonly pages: Map<string, string>;
}

export async function signInShared(
  { context, page, pages }: Fixtures,
  secretKey: Uint8Array,
  /** More init() options (e.g. `permissions`, #286). */
  options: Record<string, unknown> = {}
): Promise<FrameLocator> {
  const pubkey = getPublicKey(secretKey);
  await context.addInitScript(() =>
    window.addEventListener('message', (e) => {
      if (e.data?.type === 'NSS_GLOBAL_REQUEST')
        (window as unknown as Record<string, unknown>).lastRequest = e.data;
    })
  );
  pages.set('/', bridgePage);
  await page.goto(`${LOCAL_APP}/`);
  await page.evaluate(
    ([bunkerOrigin, more]) =>
      // biome-ignore lint/suspicious/noExplicitAny: the bridge's globals
      (window as any).NostrBridge.init({ bunkerOrigin, signInUi: 'buttons', ...more }),
    [SECURE_BUNKER, options] as const
  );
  const signer = page.frameLocator('#nostr-signer-iframe');
  await signer.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.locator('#nostr-signer-container')).toHaveCSS('height', '580px');
  const signInOpened = page.waitForEvent('popup');
  await signer.getByRole('button', { name: /^Continue with Google/ }).click();
  const signIn = await signInOpened;
  await expect(signIn.getByText('For localhost:4173')).toBeVisible();
  await signIn.evaluate(
    (grant) =>
      window.opener.postMessage(
        {
          type: 'NSS_GLOBAL_RESULT',
          grant,
          nonce: (window as unknown as { lastRequest?: { nonce: string } }).lastRequest?.nonce,
        },
        location.origin
      ),
    {
      storeKey: 'ab'.repeat(32),
      identities: [{ secretKey: Buffer.from(secretKey).toString('hex'), pubkey, label: null }],
      active: pubkey,
    }
  );
  await expect
    // biome-ignore lint/suspicious/noExplicitAny: window.nostr
    .poll(() => page.evaluate(() => (window as any).nostr.getPublicKey().catch(() => null)))
    .toBe(pubkey);
  return signer;
}
