// Released bridges against the current signer (#20): apps pin them (#18) or keep
// a copy, so a change to the signer's messages must not break them. Only what
// every release can do: newer options are tested with the current bridge.
import { readFileSync } from 'node:fs';
import type { FrameLocator, Page } from '@playwright/test';
import { verifyEvent } from 'nostr-tools/pure';
import {
  APP,
  BUNKER,
  bridgePage,
  collectSignerErrors,
  expect,
  PUBKEY,
  SECURE_BUNKER,
  SECURE_SIGNER_ORIGIN,
  test,
  waitForAuth,
} from './fixtures.js';

const read = (file: string) => readFileSync(new URL(`../${file}`, import.meta.url), 'utf8');
const versions: Record<string, { integrity: string; hosted: boolean }> = JSON.parse(
  read('bridgeVersions/versions.json')
);

// biome-ignore lint/suspicious/noExplicitAny: the page's globals (NostrBridge, nostr)
type Win = any;
const container = (page: Page) => page.locator('#nostr-signer-container');
const pubkey = (page: Page) =>
  page.evaluate(() => (window as Win).nostr.getPublicKey().catch(() => null));
const init = (page: Page, bunkerOrigin: string) =>
  page.evaluate((o) => (window as Win).NostrBridge.init({ bunkerOrigin: o }), bunkerOrigin);
const sign = (page: Page, kind: number) =>
  page.evaluate(
    (k) =>
      (window as Win).nostr
        .signEvent({ kind: k, created_at: Math.floor(Date.now() / 1000), tags: [], content: 'x' })
        .catch((e: Error) => ({ error: e.message })),
    kind
  );

for (const version of Object.keys(versions)) {
  test.describe(`bridge ${version}`, () => {
    test.use({ bridgeVersion: version });

    test.describe('with an extension', () => {
      test.withExtension();

      test('signs in, signs, stays signed in after a reload, and logs out', async ({
        page,
        pages,
      }) => {
        await collectSignerErrors(page);
        pages.set('/', bridgePage);
        await page.goto(`${APP}/`);
        await init(page, BUNKER);
        expect(await waitForAuth(page, true)).toEqual({ loggedIn: true, pubkey: PUBKEY });
        // Avatar size: the signer took WNJ_SESSION and answered with its size.
        await expect(container(page)).toHaveCSS('width', '48px');
        const signer = page.frameLocator('#nostr-signer-iframe');
        await expect(signer.locator('#view-avatar')).toBeVisible();
        expect(await sign(page, 1)).toMatchObject({ pubkey: PUBKEY });

        await page.reload();
        await init(page, BUNKER);
        expect(await waitForAuth(page, true)).toEqual({ loggedIn: true, pubkey: PUBKEY });
        await expect(signer.locator('#view-avatar')).toBeVisible();

        // From the widget: the signer tells the bridge.
        await signer.locator('#view-avatar').click();
        await signer.getByRole('button', { name: 'Log out', exact: true }).click();
        await expect
          .poll(() => page.evaluate(() => (window as Win).NostrBridge.getAuthState().loggedIn))
          .toBe(false);
        expect(await page.evaluate(() => (window as Win).signerErrors)).toEqual([]);
      });
    });

    test.describe('with the signer’s own sign-in', () => {
      // The fake Web3Auth of tests/signInFlows.spec.js (#127).
      test.use({ signerBuild: 'dist-fake', fakeRelays: true });

      const signUp = async (page: Page, signer: FrameLocator) => {
        await signer.getByRole('button', { name: 'Sign in' }).click();
        await signer.getByRole('button', { name: 'Fake google' }).click();
        await signer.getByRole('button', { name: 'Create a new account' }).click();
        await signer.getByRole('button', { name: 'Continue' }).click();
        await expect.poll(() => pubkey(page), { timeout: 15000 }).not.toBeNull();
      };

      test('signs up, signs, encrypts, shows a question, and logs out', async ({ page, pages }) => {
        pages.set(
          'signer:/app',
          `<!doctype html><script src="${SECURE_BUNKER}/nostr-bridge.js"></script><p>App</p>`
        );
        await page.goto(`${SECURE_SIGNER_ORIGIN}/app`);
        await init(page, SECURE_BUNKER);
        const signer = page.frameLocator('#nostr-signer-iframe');
        await signUp(page, signer);
        const me = await pubkey(page);
        await expect(container(page)).toHaveCSS('width', '48px');

        const note = await sign(page, 1);
        expect(note.pubkey).toBe(me);
        expect(verifyEvent(note)).toBe(true);
        const secret = await page.evaluate(
          (pk) => (window as Win).nostr.nip44.encrypt(pk, 'hello'),
          'c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5'
        );
        expect(typeof secret).toBe('string');

        // A question: the widget grows to show it, and the refusal reaches the page.
        await page.evaluate(() => {
          (window as Win).asked = (window as Win).nostr
            .signEvent({ kind: 0, created_at: 1, tags: [], content: '{}' })
            .then(
              () => 'signed',
              (e: Error) => e.message
            );
        });
        const reject = signer.getByRole('button', { name: /^(Reject|Don.t allow)$/ });
        await expect(reject).toBeVisible();
        await expect
          .poll(async () => (await container(page).boundingBox())?.width)
          .toBeGreaterThan(300);
        await expect(reject).toBeEnabled({ timeout: 4000 });
        await reject.click();
        expect(await page.evaluate(() => (window as Win).asked)).toMatch(/reject/i);

        await page.evaluate(() => (window as Win).NostrBridge.logout());
        await expect.poll(() => pubkey(page)).toBeNull();
        await expect(signer.getByRole('button', { name: 'Sign in' })).toBeVisible();
      });
    });
  });
}

test.describe('pinning a hosted release (#18)', () => {
  test.withExtension();
  const hosted = Object.entries(versions).filter(([, v]) => v.hosted);
  const page_ = (version: string, integrity: string) =>
    `<!doctype html><script src="${BUNKER}/v/${version}/nostr-bridge.js" integrity="${integrity}" crossorigin="anonymous"></script>`;

  for (const [version, { integrity }] of hosted) {
    test(`${version} loads with its hash, and not with another`, async ({ page, pages }) => {
      pages.set('/', page_(version, integrity));
      pages.set('/wrong', page_(version, `sha384-${'A'.repeat(64)}`));
      await page.goto(`${APP}/`);
      await init(page, BUNKER);
      expect(await waitForAuth(page, true)).toEqual({ loggedIn: true, pubkey: PUBKEY });
      await page.goto(`${APP}/wrong`);
      expect(await page.evaluate(() => typeof (window as Win).NostrBridge)).toBe('undefined');
    });
  }

  test('the docs show the newest release with its hash', () => {
    const newest = hosted.at(-1);
    expect(newest).toBeDefined();
    for (const doc of ['README.md', 'llms-full.txt']) {
      expect(read(doc)).toContain(`/v/${newest?.[0]}/nostr-bridge.js`);
      expect(read(doc)).toContain(newest?.[1].integrity);
    }
  });
});
