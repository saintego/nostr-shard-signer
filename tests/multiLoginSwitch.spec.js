// Multiple independent logins on one site (#307):
// 1. Two independent Web3Auth global accounts: add second, switch, reload, log out one at a time.
// 2. A Web3Auth global account alongside a NIP-46 bunker (window.nostr.js): add bunker while
//    signed in, switch back and forth, reload in each mode, log out of the bunker without
//    losing the Web3Auth account.

import { npubEncode } from 'nostr-tools/nip19';
import { getPublicKey, verifyEvent } from 'nostr-tools/pure';
import {
  bridgePage,
  expect,
  LOCAL_APP,
  panelReady,
  SECURE_BUNKER,
  SECURE_SIGNER_ORIGIN,
  SHARED_SIGN_IN,
  test,
} from './fixtures.js';

test.skip(!SHARED_SIGN_IN, 'needs shared sign-in in the build');

const keyA = '11'.repeat(32);
const keyB = '22'.repeat(32);
const A = getPublicKey(Buffer.from(keyA, 'hex'));
const B = getPublicKey(Buffer.from(keyB, 'hex'));
const WNJ_PUBKEY = '99'.repeat(32);

const fakeWnj = `window.nostr = {
  isWnj: true,
  getPublicKey: async () => {
    localStorage.setItem('wnj:bunkerPointer', '{"bunker":"x"}');
    return '${WNJ_PUBKEY}';
  },
  signEvent: async (e) => ({ ...e, pubkey: '${WNJ_PUBKEY}', id: 'wnj-id', sig: 'wnj-sig' }),
};`;

/** Signs a note through the bridge: who signed it, and whether the signature checks. */
async function signKind1(page) {
  const signed = await page.evaluate(() =>
    window.nostr
      .signEvent({ kind: 1, created_at: Math.floor(Date.now() / 1000), tags: [], content: 'x' })
      .catch((e) => ({ error: e.message }))
  );
  if (signed.error) return { error: signed.error };
  return { pubkey: signed.pubkey, valid: verifyEvent(signed) };
}

async function openProfile(signer) {
  await expect(async () => {
    if (
      !(await signer.getByRole('tab', { name: 'Accounts' }).isVisible()) &&
      !(await signer.locator('.identity-item', { hasText: 'Extension or bunker' }).isVisible())
    ) {
      await signer.getByRole('button', { name: 'Open Nostr profile' }).click({ timeout: 1000 });
    }
    await expect(signer.getByText('Identities on this site')).toBeVisible({ timeout: 1000 });
  }).toPass({ timeout: 15000 });
  await panelReady(signer.owner().page());
}

async function finishPopupGrant(popup, grant) {
  await expect(popup.getByText('For localhost:4173')).toBeVisible();
  await popup.evaluate(
    (g) =>
      window.opener.postMessage(
        { type: 'NSS_GLOBAL_RESULT', grant: g, nonce: window.lastRequest?.nonce },
        location.origin
      ),
    grant
  );
}

test('two independent global accounts: add, switch, reload, and log out one without losing the other', async ({
  context,
  page,
  pages,
}) => {
  await context.addInitScript(() =>
    window.addEventListener('message', (e) => {
      if (e.data?.type === 'NSS_GLOBAL_REQUEST') window.lastRequest = e.data;
    })
  );
  pages.set('/', bridgePage);
  await page.goto(`${LOCAL_APP}/`);
  await page.evaluate((bunkerOrigin) => {
    window.authLog = [];
    NostrBridge.onAuthChange((s) => window.authLog.push(s));
    return NostrBridge.init({ bunkerOrigin, signInUi: 'buttons', forceIframe: true });
  }, SECURE_BUNKER);

  const signer = page.frameLocator('#nostr-signer-iframe');
  await signer.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.locator('#nostr-signer-container')).toHaveCSS('height', '580px');
  const popup1Promise = page.waitForEvent('popup');
  await signer.getByRole('button', { name: /^Continue with Google/ }).click();
  await finishPopupGrant(await popup1Promise, {
    storeKey: 'aa'.repeat(32),
    identities: [{ secretKey: keyA, pubkey: A, label: 'Personal' }],
    active: A,
  });
  await expect
    .poll(() => page.evaluate(() => window.nostr.getPublicKey().catch(() => null)))
    .toBe(A);

  // Add a second independent global account from the Accounts tab.
  await openProfile(signer);
  await expect(page.locator('#nostr-signer-container')).toHaveCSS('height', '580px');
  const popup2Promise = page.waitForEvent('popup');
  await signer.getByRole('button', { name: 'Add another account' }).click();
  await finishPopupGrant(await popup2Promise, {
    storeKey: 'bb'.repeat(32),
    identities: [{ secretKey: keyB, pubkey: B, label: 'Work' }],
    active: B,
  });
  await expect
    .poll(() => page.evaluate(() => window.nostr.getPublicKey().catch(() => null)))
    .toBe(B);

  // Both accounts are listed, with the linkability warning and per-account logout.
  await openProfile(signer);
  await expect(signer.getByText('Personal')).toBeVisible();
  await expect(signer.getByText('Work')).toBeVisible();
  await expect(
    signer.getByText('This site can tell that these identities belong to the same person.')
  ).toBeVisible();
  await expect(signer.getByRole('button', { name: 'Log out of this account' })).toBeVisible();

  // Switch back to Account A.
  await signer.getByRole('button', { name: 'Use this one' }).click();
  await expect
    .poll(() => page.evaluate(() => window.nostr.getPublicKey().catch(() => null)))
    .toBe(A);

  // Reload: restores Account A and keeps Account B in the switcher.
  await page.reload();
  await page.evaluate((bunkerOrigin) => {
    window.authLog = [];
    NostrBridge.onAuthChange((s) => window.authLog.push(s));
    return NostrBridge.init({ bunkerOrigin, signInUi: 'buttons', forceIframe: true });
  }, SECURE_BUNKER);
  await expect
    .poll(() => page.evaluate(() => window.nostr.getPublicKey().catch(() => null)))
    .toBe(A);

  // Log out of Account A only -> switches cleanly to Account B without logging out.
  await openProfile(signer);
  await expect(signer.getByText('Work')).toBeVisible();
  await signer.getByRole('button', { name: 'Log out of this account' }).click();
  await expect
    .poll(() => page.evaluate(() => window.nostr.getPublicKey().catch(() => null)))
    .toBe(B);

  // Reload: Account B stays signed in, Account A is gone.
  await page.reload();
  await page.evaluate((bunkerOrigin) => {
    return NostrBridge.init({ bunkerOrigin, signInUi: 'buttons', forceIframe: true });
  }, SECURE_BUNKER);
  await expect
    .poll(() => page.evaluate(() => window.nostr.getPublicKey().catch(() => null)))
    .toBe(B);
  await openProfile(signer);
  await expect(signer.getByText('Personal')).toHaveCount(0);
  await expect(signer.getByRole('button', { name: 'Log out', exact: true })).toBeVisible();

  // Log out of the last account -> fully signed out.
  await signer.getByRole('button', { name: 'Log out', exact: true }).click();
  await expect
    .poll(() => page.evaluate(() => window.nostr.getPublicKey().catch(() => null)))
    .toBeNull();
});

test.describe('Web3Auth alongside an external Nostr bunker', () => {
  test.use({ bridgePatch: { from: 's.integrity = WNJ_INTEGRITY;', to: '' } });

  /** Signs in with Account A, then adds the bunker from the switcher: it is in use. */
  async function signInWithBunker({ context, page, pages }) {
    await context.addInitScript(() =>
      window.addEventListener('message', (e) => {
        if (e.data?.type === 'NSS_GLOBAL_REQUEST') window.lastRequest = e.data;
      })
    );
    pages.set('/', bridgePage);
    await page.route('https://cdn.jsdelivr.net/npm/window.nostr.js@*/**', (route) =>
      route.fulfill({
        contentType: 'text/javascript',
        headers: { 'access-control-allow-origin': '*' },
        body: fakeWnj,
      })
    );

    const init = () =>
      page.evaluate((bunkerOrigin) => {
        window.authLog = [];
        NostrBridge.onAuthChange((s) => window.authLog.push(s));
        return NostrBridge.init({ bunkerOrigin, signInUi: 'buttons' });
      }, SECURE_BUNKER);

    await page.goto(`${LOCAL_APP}/`);
    await init();

    const signer = page.frameLocator('#nostr-signer-iframe');
    await signer.getByRole('button', { name: 'Sign in' }).click();
    await expect(page.locator('#nostr-signer-container')).toHaveCSS('height', '580px');
    const popupPromise = page.waitForEvent('popup');
    await signer.getByRole('button', { name: /^Continue with Google/ }).click();
    await finishPopupGrant(await popupPromise, {
      storeKey: 'aa'.repeat(32),
      identities: [{ secretKey: keyA, pubkey: A, label: 'Personal' }],
      active: A,
    });
    await expect
      .poll(() => page.evaluate(() => window.nostr.getPublicKey().catch(() => null)))
      .toBe(A);

    // Add a Nostr bunker while signed in to Web3Auth.
    await openProfile(signer);
    await expect(page.locator('#nostr-signer-container')).toHaveCSS('height', '580px');
    await signer.getByRole('button', { name: 'Add another account' }).click();
    await signer.getByRole('button', { name: 'Nostr signer or bunker' }).click();
    await expect
      .poll(() => page.evaluate(() => window.nostr.getPublicKey().catch(() => null)))
      .toBe(WNJ_PUBKEY);
    return { signer, init };
  }

  test('add a bunker while signed in, switch both ways, reload, and log out of the bunker only', async ({
    context,
    page,
    pages,
  }) => {
    const { signer, init } = await signInWithBunker({ context, page, pages });
    expect((await page.evaluate(() => window.nostr.signEvent({ kind: 1 }))).sig).toBe('wnj-sig');

    // Reload while bunker is active -> stays on bunker, and Web3Auth is still in the switcher.
    await page.reload();
    await init();
    await expect
      .poll(() => page.evaluate(() => window.nostr.getPublicKey().catch(() => null)))
      .toBe(WNJ_PUBKEY);
    await openProfile(signer);
    await expect(signer.getByText('Personal')).toBeVisible();
    await expect(
      signer.locator('.identity-item', { hasText: 'Extension or bunker' })
    ).toBeVisible();
    await expect(signer.getByText('kept in your signer app, such as Amber')).toBeVisible(); // #169

    // Switch back to Web3Auth without disconnecting the bunker.
    await signer.getByRole('button', { name: 'Use this one' }).click();
    await expect
      .poll(() => page.evaluate(() => window.nostr.getPublicKey().catch(() => null)))
      .toBe(A);

    // Reload while Web3Auth is active -> stays on Web3Auth, and bunker is still in the switcher.
    await page.reload();
    await init();
    await expect
      .poll(() => page.evaluate(() => window.nostr.getPublicKey().catch(() => null)))
      .toBe(A);
    await openProfile(signer);
    const bunkerItem = signer.locator('.identity-item', { hasText: 'Extension or bunker' });
    await expect(bunkerItem).toContainText(npubEncode(WNJ_PUBKEY).slice(0, 12));

    // The page can't switch the signer to an account the user didn't choose, list one
    // in the switcher, or switch back to the bunker on its own (#67): it still signs as A.
    const forged = 'ab'.repeat(32);
    await page.evaluate(
      ([pk, wnj, origin]) => {
        const w = document.querySelector('#nostr-signer-iframe').contentWindow;
        w.postMessage({ type: 'WNJ_SESSION', pubkey: pk, active: false }, origin);
        w.postMessage({ type: 'WNJ_SESSION', pubkey: pk }, origin);
        w.postMessage({ type: 'WNJ_SESSION', pubkey: wnj }, origin);
      },
      [forged, WNJ_PUBKEY, SECURE_SIGNER_ORIGIN]
    );
    expect(await signKind1(page)).toEqual({ pubkey: A, valid: true });
    await expect(bunkerItem).toContainText(npubEncode(WNJ_PUBKEY).slice(0, 12));
    await expect(signer.locator('.identity-item', { hasText: 'In use' })).toContainText('Personal');

    // Switch back to bunker, then log out of the bunker only -> falls back to Web3Auth.
    await signer.getByRole('button', { name: 'Use this one' }).click();
    await expect
      .poll(() => page.evaluate(() => window.nostr.getPublicKey().catch(() => null)))
      .toBe(WNJ_PUBKEY);
    await openProfile(signer);
    await signer.getByRole('button', { name: 'Log out of this account' }).click();
    await expect
      .poll(() => page.evaluate(() => window.nostr.getPublicKey().catch(() => null)))
      .toBe(A);
    // The Web3Auth key still signs after the bunker was in use: switching to the
    // bunker must not wipe the key the cached account keeps.
    expect(await signKind1(page)).toEqual({ pubkey: A, valid: true });
  });

  test('Log out of all accounts signs out the bunker and the cached account, also after a reload', async ({
    context,
    page,
    pages,
  }) => {
    const { signer, init } = await signInWithBunker({ context, page, pages });
    await openProfile(signer);
    const logOutThis = signer.getByRole('button', { name: 'Log out of this account' });
    const logOutAll = signer.getByRole('button', { name: 'Log out of all accounts' });
    const [thisBox, allBox] = await Promise.all([
      logOutThis.boundingBox(),
      logOutAll.boundingBox(),
    ]);
    expect(thisBox).not.toBeNull();
    expect(allBox).not.toBeNull();
    expect(allBox.y).toBeGreaterThanOrEqual(thisBox.y + thisBox.height);
    await logOutAll.click();
    await expect
      .poll(() => page.evaluate(() => window.nostr.getPublicKey().catch(() => null)))
      .toBeNull();
    await expect(signer.getByRole('button', { name: 'Sign in' })).toBeVisible();

    await page.reload();
    await init();
    await expect(signer.getByRole('button', { name: 'Sign in' })).toBeVisible();
    expect(await page.evaluate(() => window.nostr.getPublicKey().catch(() => null))).toBeNull();
  });
});
