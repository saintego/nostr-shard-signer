// The whole shared sign-in at phone size, with the test build's fake Web3Auth
// (#127): the widget, the sign-in window, and what a user sees and can tap.
// Each state's screenshot is attached to the test's results.
//
// The site runs on the signer's own origin (as on the preview), so the widget
// and the window share the test build's Evolu stores, which stay on the device
// with sync off. Real users always go through memory and Evolu's sync: that
// part, and a second site, aren't covered here.
import { readFileSync } from 'node:fs';
import { devices } from '@playwright/test';
import {
  expect,
  OWN_SIGNER_ORIGIN,
  PUBKEY,
  SECURE_BUNKER,
  SECURE_SIGNER_ORIGIN,
  test,
} from './fixtures.js';

const { defaultBrowserType: _, ...pixel } = devices['Pixel 7'];
test.use({ ...pixel, signerBuild: 'dist-fake', fakeRelays: true });

const appPage = `<!doctype html><html><head>
<meta name="viewport" content="width=device-width, initial-scale=1">
<script src="${SECURE_BUNKER}/nostr-bridge.js"></script>
</head><body><p>App</p></body></html>`;

async function openApp(page, pages) {
  pages.set('signer:/app', appPage);
  await page.goto(`${SECURE_SIGNER_ORIGIN}/app`);
  await page.evaluate((bunkerOrigin) => {
    window.auth = [];
    NostrBridge.onAuthChange((s) => window.auth.push(s.pubkey));
    return NostrBridge.init({ bunkerOrigin });
  }, SECURE_BUNKER);
  return page.frameLocator('#nostr-signer-iframe');
}

const pubkey = (page) => page.evaluate(() => window.nostr.getPublicKey().catch(() => null));

/**
 * Clicks a button that closes its window (the sign-in window's Done, Create):
 * the close can end the click before it returns (#159).
 */
async function closingClick(win, button) {
  await Promise.all([
    win.waitForEvent('close', { timeout: 20000 }),
    button.click().catch((e) => {
      if (!/closed/.test(String(e))) throw e;
    }),
  ]);
}

/**
 * Opens the widget's panel, once: inside a retry, clicking the avatar again
 * would close the panel it opened (#159).
 */
async function openPanel(signer) {
  if (await signer.getByRole('tab', { name: 'Accounts' }).isVisible()) return;
  await signer.getByRole('button', { name: 'Open Nostr profile' }).click({ timeout: 1000 });
}

/** Waits until the widget's size stops changing (it's animated). */
async function settled(page) {
  const box = page.locator('#nostr-signer-container');
  if (!(await box.count())) return;
  let last = '';
  await expect
    .poll(async () => {
      const now = JSON.stringify(await box.boundingBox());
      const same = now === last;
      last = now;
      return same;
    })
    .toBe(true);
}

/** A screenshot once the widget has settled, attached and saved in the test's output folder. */
async function snap(page, name) {
  await settled(page);
  const body = await page.screenshot({ path: test.info().outputPath(`${name}.png`) });
  await test.info().attach(name, { body, contentType: 'image/png' });
}

/** Signs in a new user in the widget: the panel, "Create a new account", name and picture. */
async function signUp(page, signer) {
  await signer.getByRole('button', { name: 'Sign in' }).click();
  const panel = signer.getByRole('dialog', { name: 'Web3Auth sign-in' });
  await expect(panel).toBeVisible();
  await snap(page, '1 panel in the widget');
  await panel.getByRole('button', { name: 'Fake google' }).click();
  await expect(signer.getByText('No account uses this Google sign-in yet')).toBeVisible();
  await snap(page, '2 no account yet');
  await signer.getByRole('button', { name: 'Create a new account' }).click();
  await expect(signer.getByText('Your Nostr account is ready')).toBeVisible();
  await snap(page, '3 name and picture');
  await signer.getByRole('button', { name: 'Continue' }).click();
  await expect.poll(() => pubkey(page), { timeout: 15000 }).not.toBeNull();
  await snap(page, '4 signed in');
}

async function logOut(page, signer) {
  await expect(async () => {
    await openPanel(signer);
    await signer.getByRole('button', { name: 'Log out' }).first().click({ timeout: 1000 });
  }).toPass({ timeout: 15000 });
  await expect.poll(() => pubkey(page)).toBeNull();
}

test('a new user signs up in the widget, without the window', async ({ page, pages }) => {
  const popups = [];
  page.on('popup', (p) => popups.push(p));
  const signer = await openApp(page, pages);
  await signUp(page, signer);
  expect(popups).toHaveLength(0);
  // Connect only (#210): no wallet "Verify your account" step after sign-in.
  const frame = page.frames().find((f) => f.url().includes('signer.html'));
  expect(await frame.evaluate(() => window.fakeW3aOptions?.initialAuthenticationMode)).toBe(
    'connect-only'
  );
});

test('login() right after init() opens the panel: it waits until the signer listens', async ({
  page,
  pages,
}) => {
  pages.set('signer:/app', appPage);
  await page.goto(`${SECURE_SIGNER_ORIGIN}/app`);
  await page.evaluate(async (bunkerOrigin) => {
    await NostrBridge.init({ bunkerOrigin });
    await NostrBridge.login();
  }, SECURE_BUNKER);
  const signer = page.frameLocator('#nostr-signer-iframe');
  await expect(signer.getByRole('dialog', { name: 'Web3Auth sign-in' })).toBeVisible();
});

test('#212: from the panel to the next step, the widget never drops back to button size', async ({
  page,
  pages,
}) => {
  const signer = await openApp(page, pages);
  // Every height the bridge gives the widget's container.
  await page.evaluate(() => {
    window.heights = [];
    const box = document.getElementById('nostr-signer-container');
    new MutationObserver(() => window.heights.push(Number.parseFloat(box.style.height))).observe(
      box,
      {
        attributes: true,
        attributeFilter: ['style'],
      }
    );
  });
  await signer.getByRole('button', { name: 'Sign in' }).click();
  const panel = signer.getByRole('dialog', { name: 'Web3Auth sign-in' });
  await expect(panel).toBeVisible();
  await panel.getByRole('button', { name: 'Fake google' }).click();
  await expect(signer.getByText('No account uses this Google sign-in yet')).toBeVisible();
  const heights = await page.evaluate(() => window.heights);
  const opened = heights.findIndex((h) => h > 100);
  expect(opened).toBeGreaterThanOrEqual(0);
  // Button size is under 100px; after the panel opened, none of that.
  expect(heights.slice(opened).filter((h) => h < 100)).toEqual([]);
});

test('log out, reload: still signed out; sign in again: straight in the widget', async ({
  page,
  pages,
}) => {
  const popups = [];
  page.on('popup', (p) => popups.push(p));
  let signer = await openApp(page, pages);
  await signUp(page, signer);
  const first = await pubkey(page);
  await logOut(page, signer);
  await page.reload();
  signer = await openApp(page, pages);
  await expect(signer.getByRole('button', { name: 'Sign in' })).toBeVisible();
  expect(await pubkey(page)).toBeNull();
  await snap(page, '5 signed out after reload');
  // Returning: the site already uses this identity, so no window.
  await signer.getByRole('button', { name: 'Sign in' }).click();
  await signer.getByRole('button', { name: 'Fake google' }).click();
  await expect.poll(() => pubkey(page), { timeout: 20000 }).toBe(first);
  expect(popups).toHaveLength(0);
});

test('Add or manage identities: the window signs in, and its buttons respond', async ({
  page,
  pages,
}) => {
  const signer = await openApp(page, pages);
  await signUp(page, signer);
  await expect(async () => {
    await openPanel(signer);
    await expect(signer.getByRole('button', { name: 'Add or manage identities' })).toBeVisible({
      timeout: 1000,
    });
  }).toPass({ timeout: 15000 });
  const opened = page.waitForEvent('popup');
  await signer.getByRole('button', { name: 'Add or manage identities' }).click();
  const win = await opened;
  await win.setViewportSize(pixel.viewport);
  // The window opens Web3Auth's panel by itself; its button must be tappable.
  await win.getByRole('button', { name: 'Fake google' }).click();
  // It opens at Manage: the identities this site uses, with Unpair (#129).
  await expect(win.getByRole('heading', { name: 'Identities on signer.test' })).toBeVisible({
    timeout: 20000,
  });
  await expect(win.getByRole('button', { name: 'Unpair' })).toBeVisible();
  await snap(win, '6 window: Manage');
  // Nothing covers the window: "Create a new identity" opens its form, Back returns.
  await win.getByRole('button', { name: 'Create a new identity' }).click();
  await expect(win.getByRole('heading', { name: 'A new identity' })).toBeVisible();
  await win.getByRole('button', { name: 'Back' }).click();
  // Done leads to the main page (#225); "Back to signer.test" applies and closes.
  await win.getByRole('button', { name: 'Done' }).click();
  await expect(win.getByRole('button', { name: 'Back up your account' })).toBeVisible();
  await closingClick(win, win.getByRole('button', { name: 'Back to signer.test' }));
  await expect.poll(() => pubkey(page)).not.toBeNull();
});

test('Manage: an unpaired identity is listed under the others and can be paired again (#189)', async ({
  page,
  pages,
}) => {
  // Two trips through the sign-in window, each up to 20 s under load (#159).
  test.setTimeout(60000);
  const signer = await openApp(page, pages);
  await signUp(page, signer);
  const openManage = async () => {
    await expect(async () => {
      await openPanel(signer);
      await expect(signer.getByRole('button', { name: 'Add or manage identities' })).toBeVisible({
        timeout: 1000,
      });
    }).toPass({ timeout: 15000 });
    const opened = page.waitForEvent('popup');
    await signer.getByRole('button', { name: 'Add or manage identities' }).click();
    const win = await opened;
    await win.getByRole('button', { name: 'Fake google' }).click();
    await expect(win.getByRole('heading', { name: 'Identities on signer.test' })).toBeVisible({
      timeout: 20000,
    });
    return win;
  };
  // A second identity, paired with this site.
  let win = await openManage();
  await win.getByRole('button', { name: 'Create a new identity' }).click();
  await closingClick(win, win.getByRole('button', { name: 'Create', exact: true }));
  // Unpair one: it stays in the account, listed under the others, and can be paired again.
  win = await openManage();
  await expect(win.getByRole('button', { name: 'Unpair' })).toHaveCount(2);
  await win.getByRole('button', { name: 'Unpair' }).first().click();
  await expect(win.getByText('Your other identities')).toBeVisible();
  await expect(win.getByRole('button', { name: 'Unpair' })).toHaveCount(1);
  await snap(win, 'manage: other identities');
  await win.getByRole('button', { name: 'Pair with signer.test' }).click();
  await expect(win.getByRole('button', { name: 'Unpair' })).toHaveCount(2);
  await expect(win.getByText('Your other identities')).toHaveCount(0);
  // Done applies it on the site: the widget lists both identities (#192).
  // Done leads to the main page (#225); "Back to signer.test" applies and closes.
  await win.getByRole('button', { name: 'Done' }).click();
  await expect(win.getByRole('button', { name: 'Back up your account' })).toBeVisible();
  await closingClick(win, win.getByRole('button', { name: 'Back to signer.test' }));
  await expect(async () => {
    await openPanel(signer);
    await expect(signer.getByText('Identity 2')).toBeVisible({ timeout: 1000 });
  }).toPass({ timeout: 15000 });
  await expect(signer.getByText('Identity 1')).toBeVisible();
});

test("an identity's sites: one is removed after a confirmation, with what it was allowed (#303)", async ({
  page,
  pages,
}) => {
  test.setTimeout(60000);
  const signer = await openApp(page, pages);
  await signUp(page, signer);
  await expect(async () => {
    await openPanel(signer);
    await expect(signer.getByRole('button', { name: 'Add or manage identities' })).toBeVisible({
      timeout: 1000,
    });
  }).toPass({ timeout: 15000 });
  const opened = page.waitForEvent('popup');
  await signer.getByRole('button', { name: 'Add or manage identities' }).click();
  const win = await opened;
  await win.getByRole('button', { name: 'Fake google' }).click();
  await expect(win.getByRole('heading', { name: 'Identities on signer.test' })).toBeVisible({
    timeout: 20000,
  });
  await win.getByRole('button', { name: 'Sites', exact: true }).first().click();
  await expect(win.getByRole('heading', { name: 'Sites using Identity 1' })).toBeVisible();
  const row = win.getByRole('listitem').filter({ hasText: 'signer.test' });
  await expect(row.getByText('This site')).toBeVisible();
  await expect(row.getByText('Created it')).toBeVisible();
  // Cancel keeps it; Remove asks first, then removes it.
  await row.getByRole('button', { name: 'Remove' }).click();
  await expect(row.getByText('Remove signer.test from Identity 1?')).toBeVisible();
  await snap(win, 'sites: confirm');
  await row.getByRole('button', { name: 'Cancel' }).click();
  await expect(row.getByText('Remove signer.test from Identity 1?')).toHaveCount(0);
  await row.getByRole('button', { name: 'Remove' }).click();
  await row.getByRole('button', { name: 'Remove' }).last().click();
  await expect(win.getByText('No site uses Identity 1.')).toBeVisible({ timeout: 10000 });
  await win.getByRole('button', { name: 'Back' }).click();
  await expect(win.getByText('No identity is paired with signer.test now')).toBeVisible();
});

test.describe('a slow relay', () => {
  // Profile reads answer after 4 s: the panel is open before the profile arrives,
  // also under load (#159; 3 s wasn't always enough), and the widget's read
  // still waits for it (it waits up to 5 s, profileRead.ts).
  test.use({ fakeRelays: 4000 });

  test('the Profile tab fills in when the profile arrives, without switching tabs', async ({
    page,
    pages,
  }) => {
    let signer = await openApp(page, pages);
    await signUp(page, signer); // with the sign-in account's name, "Alice"
    await page.reload();
    signer = await openApp(page, pages);
    // Open the panel and the Profile tab as soon as possible, before the relays answer.
    await expect(async () => {
      await openPanel(signer);
      await signer.getByRole('tab', { name: 'Profile' }).click({ timeout: 1000 });
    }).toPass({ timeout: 15000 });
    await expect(signer.getByText('Loading your profile from the relays…')).toBeVisible();
    await expect(signer.locator('#pm-name')).toHaveValue('Alice', { timeout: 15000 });
  });
});

test('Sign in: no empty panel while Web3Auth loads; the widget waits button-sized', async ({
  page,
  pages,
}) => {
  const signer = await openApp(page, pages);
  // Web3Auth takes a while to load its project (here 1.5 s).
  await page.evaluate(() => localStorage.setItem('fake-w3a-init-ms', '1500'));
  await signer.getByRole('button', { name: 'Sign in' }).click();
  await page.waitForTimeout(700);
  await snap(page, '0 while Web3Auth loads');
  const box = await page.locator('#nostr-signer-container').boundingBox();
  expect(box?.height ?? 0).toBeLessThan(100);
  await expect(signer.getByRole('dialog', { name: 'Web3Auth sign-in' })).toBeVisible();
});

test("shared mode: the widget's Keys tab doesn't show the nsec; Export key opens the window", async ({
  page,
  pages,
}) => {
  const signer = await openApp(page, pages);
  await signUp(page, signer);
  await expect(async () => {
    await openPanel(signer);
    await signer.getByRole('tab', { name: 'Keys' }).click({ timeout: 1000 });
  }).toPass({ timeout: 15000 });
  await expect(signer.getByText('Public key (npub)')).toBeVisible();
  // A page could cover the widget and get the user to reveal or copy it (#62, #130).
  await expect(signer.getByText('Secret key (nsec)')).toHaveCount(0);
  await expect(signer.getByRole('button', { name: /Reveal|Copy nsec/ })).toHaveCount(0);
  await snap(page, '7 keys tab');
  const opened = page.waitForEvent('popup');
  await signer.getByRole('button', { name: 'Export key' }).click();
  await opened;
});

test('Accounts tab: full height on a phone, Log out in view; Back up opens the window at Backup', async ({
  page,
  pages,
}) => {
  const signer = await openApp(page, pages);
  await signUp(page, signer);
  await expect(async () => {
    await openPanel(signer);
    await expect(signer.getByRole('tab', { name: 'Accounts' })).toHaveAttribute(
      'aria-selected',
      'true',
      { timeout: 1000 }
    );
  }).toPass({ timeout: 15000 });
  await settled(page);
  // On a phone, the open widget takes the screen's height (#301).
  const box = await page.locator('#nostr-signer-container').boundingBox();
  const screen = page.viewportSize();
  expect(box?.height).toBeGreaterThan((screen?.height ?? 0) - 60);
  expect(box?.y).toBeGreaterThanOrEqual(0);
  // An edge the page can't blend into, dark on dark (#301).
  const edge = await signer
    .locator('#view-profile')
    .evaluate((el) => getComputedStyle(el).borderTopWidth);
  expect(edge).toBe('1px');
  // In view, without scrolling (#132), and pinned to the bottom as the rest scrolls (#301).
  await expect(signer.getByRole('button', { name: 'Log out' })).toBeInViewport();
  await signer.locator('#view-profile').evaluate((el) => {
    el.scrollTop = 0;
  });
  const logout = await signer.getByRole('button', { name: 'Log out' }).boundingBox();
  expect((logout?.y ?? 0) + (logout?.height ?? 0)).toBeLessThanOrEqual(box?.y + box?.height);
  await expect(signer.getByRole('button', { name: 'Back up your account' })).toBeInViewport();
  await snap(page, '8 account tab');
  const opened = page.waitForEvent('popup');
  await signer.getByRole('button', { name: 'Back up your account' }).click();
  const win = await opened;
  await win.setViewportSize(pixel.viewport);
  await win.getByRole('button', { name: 'Fake google' }).click();
  await expect(win.getByRole('heading', { name: 'Back up your account' })).toBeVisible({
    timeout: 20000,
  });
  await snap(win, '9 window: backup');
});

test("the page's NostrBridge.logout() after a reload signs out on this site (#121)", async ({
  page,
  pages,
}) => {
  let signer = await openApp(page, pages);
  await signUp(page, signer);
  await page.reload();
  signer = await openApp(page, pages);
  await expect.poll(() => pubkey(page), { timeout: 15000 }).not.toBeNull();
  await page.evaluate(() => NostrBridge.logout());
  await expect.poll(() => pubkey(page)).toBeNull();
  await page.reload();
  signer = await openApp(page, pages);
  await expect(signer.getByRole('button', { name: 'Sign in' })).toBeVisible();
  expect(await pubkey(page)).toBeNull();
});

test('the canary (#91): a site added to the shared project pauses new sign-ins', async ({
  page,
  pages,
}) => {
  // The shared project's public configuration (C15), with one unexpected site.
  await page.route('https://api.web3auth.io/signer-service/api/v2/configuration**', (route) =>
    route.fulfill({
      contentType: 'application/json',
      body: JSON.stringify({
        enableKeyExport: true,
        whitelist: { urls: [SECURE_SIGNER_ORIGIN, 'https://evil.example'], signed_urls: {} },
      }),
    })
  );
  const signer = await openApp(page, pages);
  await signer.getByRole('button', { name: 'Sign in' }).click();
  await expect(signer.getByText('Sign-in paused')).toBeVisible();
  await expect(signer.getByRole('dialog', { name: 'Web3Auth sign-in' })).toHaveCount(0);
  await snap(page, 'canary paused');
  expect(await pubkey(page)).toBeNull();
});

test('#134: "Create a new account" and "Continue" ignore clicks until they are armed', async ({
  page,
  pages,
}) => {
  const signer = await openApp(page, pages);
  await signer.getByRole('button', { name: 'Sign in' }).click();
  await signer.getByRole('button', { name: 'Fake google' }).click();
  const create = signer.getByRole('button', { name: 'Create a new account' });
  await expect(create).toBeVisible();
  // Right after the step appears: disabled, so a click the user didn't see does nothing.
  await expect(create).toHaveAttribute('data-armed', 'false');
  await expect(create).toHaveAttribute('data-armed', 'true');
  await create.click();
  const next = signer.getByRole('button', { name: 'Continue' });
  await expect(next).toBeVisible();
  await expect(next).toHaveAttribute('data-armed', 'false');
  await expect(next).toHaveAttribute('data-armed', 'true');
});

test('#66: app keys in shared mode name the shared sign-in, and adding a passkey promises nothing more', async ({
  page,
  pages,
}) => {
  const signer = await openApp(page, pages);
  await signUp(page, signer);
  // An app asks for its own key: the choice opens in the signer's window (#62).
  void page.evaluate(() => window.nostr.evolustr.getWrapKey().catch(() => {}));
  const opened = page.waitForEvent('popup');
  await signer.getByRole('button', { name: 'Review this request' }).click();
  const popup = await opened;
  await expect(popup.getByText(/whoever runs the shared sign-in you used/)).toBeVisible();
  await expect(popup.getByText(/this site's Web3Auth project/)).toHaveCount(0);
  await expect(
    popup.getByText('This choice can’t be changed later for data you already have.')
  ).toBeVisible();
  // The popup closes itself on the answer, which can end the click early (#159).
  await closingClick(popup, popup.getByRole('button', { name: 'With my login' }));
  const settings = signer.getByRole('tab', { name: 'Settings' });
  await expect(async () => {
    await openPanel(signer);
    await settings.click({ timeout: 1000 });
  }).toPass({ timeout: 15000 });
  await expect(
    signer.getByText(/whoever runs the shared sign-in you used could recover keys/)
  ).toBeVisible({
    timeout: 15000,
  });
  await expect(signer.getByText(/doesn’t take their access away/)).toBeVisible();
  await expect(signer.getByRole('button', { name: 'Add a passkey' })).toBeVisible();
  await expect(signer.getByText(/with you alone/)).toHaveCount(0);
  await expect(signer.getByRole('button', { name: /passkey instead/ })).toHaveCount(0);
  // #67: the unlocked master key stays in memory, not in the origin's sessionStorage.
  const frame = page.frames().find((f) => f.url().includes('signer.html'));
  const stored = await frame.evaluate(() =>
    Object.keys(sessionStorage).filter((k) => k.startsWith('evolustr_m:'))
  );
  expect(stored).toEqual([]);
});

test('#67: during a signer session the page can neither claim another pubkey nor end it', async ({
  page,
  pages,
}) => {
  const signer = await openApp(page, pages);
  await signUp(page, signer);
  const own = await pubkey(page);
  const send = (msg) =>
    page.evaluate(
      ([m, origin]) =>
        document.querySelector('#nostr-signer-iframe').contentWindow.postMessage(m, origin),
      [msg, SECURE_SIGNER_ORIGIN]
    );
  await send({ type: 'WNJ_SESSION', pubkey: 'ab'.repeat(32) });
  await send({ type: 'WNJ_DISCONNECT' });
  await page.waitForTimeout(500);
  expect(await pubkey(page)).toBe(own);
  expect(await page.evaluate(() => window.auth.at(-1))).toBe(own);
  await expect(signer.getByRole('button', { name: 'Open Nostr profile' })).toBeVisible();
});

test('#67: the bridge confirms to the signer that this page embeds it (the Firefox check)', async ({
  page,
  pages,
}) => {
  const signer = await openApp(page, pages);
  await expect(signer.getByRole('button', { name: 'Sign in' })).toBeVisible();
  const frame = page.frames().find((f) => f.url().includes('signer.html'));
  const answer = await frame.evaluate(
    (origin) =>
      new Promise((resolve) => {
        window.addEventListener('message', (e) => {
          if (e.source === window.parent && e.data?.type === 'SIGNER_PONG') resolve(e.data.nonce);
        });
        window.parent.postMessage({ type: 'SIGNER_PING', nonce: 'n-123' }, origin);
        setTimeout(() => resolve(null), 2000);
      }),
    SECURE_SIGNER_ORIGIN
  );
  expect(answer).toBe('n-123');
});

test('#137: bringing an account over waits for a backup or an explicit skip', async ({
  page,
  pages,
}) => {
  const signer = await openApp(page, pages);
  await signUp(page, signer);
  const frame = page.frames().find((f) => f.url().includes('signer.html'));
  // What the widget sends for "Use this account on other sites" (D9).
  const opened = page.waitForEvent('popup');
  await frame.evaluate((site) => {
    window.results = [];
    const key = Array.from(crypto.getRandomValues(new Uint8Array(32)), (b) =>
      b.toString(16).padStart(2, '0')
    ).join('');
    const w = window.open(`${location.pathname}?global-signin=1`, '_blank');
    window.addEventListener('message', (e) => {
      if (e.source !== w) return;
      if (e.data?.type === 'NSS_GLOBAL_READY')
        w.postMessage(
          { type: 'NSS_GLOBAL_REQUEST', site, intent: 'bring-over', siteKey: key },
          location.origin
        );
      if (e.data?.type === 'NSS_GLOBAL_RESULT') window.results.push(e.data);
    });
  }, SECURE_SIGNER_ORIGIN);
  const popup = await opened;
  await popup.getByRole('button', { name: 'Fake google' }).click();
  await expect(popup.getByText('Back up the account you brought over')).toBeVisible({
    timeout: 20000,
  });
  await snap(popup, 'bring-over backup step');
  // Nothing reported yet: the site isn't told until the user backs up or skips.
  expect(await frame.evaluate(() => window.results)).toEqual([]);
  await popup.getByRole('button', { name: 'Back up now' }).click();
  await expect(popup.getByRole('button', { name: /Back up|Save|Download/ }).first()).toBeVisible();
  expect(await frame.evaluate(() => window.results)).toEqual([]);
  await popup.getByRole('button', { name: /^Close$/ }).click();
  // Closing without a backup isn't a knowing skip (#158): the widget asks for one.
  await expect
    .poll(() => frame.evaluate(() => window.results.map((r) => r.error)))
    .toEqual(['BROUGHT_OVER_UNSAVED']);
});

test("#144: the window sends nothing once the site navigated the widget's frame", async ({
  page,
  pages,
}) => {
  pages.set('signer:/elsewhere', '<!doctype html><title>Another page on the signer origin</title>');
  const signer = await openApp(page, pages);
  await signUp(page, signer);
  const frame = page.frames().find((f) => f.url().includes('signer.html'));
  const opened = page.waitForEvent('popup');
  await frame.evaluate((site) => {
    const key = 'ab'.repeat(32);
    const w = window.open(`${location.pathname}?global-signin=1`, '_blank');
    window.addEventListener('message', (e) => {
      if (e.source === w && e.data?.type === 'NSS_GLOBAL_READY')
        w.postMessage(
          { type: 'NSS_GLOBAL_REQUEST', site, intent: 'bring-over', siteKey: key },
          location.origin
        );
    });
  }, SECURE_SIGNER_ORIGIN);
  const popup = await opened;
  await popup.getByRole('button', { name: 'Fake google' }).click();
  await expect(popup.getByText('Back up the account you brought over')).toBeVisible({
    timeout: 20000,
  });
  // The site puts another page of the signer's origin in the widget's frame.
  await page.evaluate((url) => {
    document.querySelector('#nostr-signer-iframe').src = url;
  }, `${SECURE_SIGNER_ORIGIN}/elsewhere`);
  await expect.poll(() => page.frames().some((f) => f.url().endsWith('/elsewhere'))).toBe(true);
  await popup.getByRole('button', { name: 'Skip: I may lose this account' }).click();
  await expect(
    popup.getByText(/changed while you were signing in, so nothing was sent/)
  ).toBeVisible();
  // Nothing can reach the site from this window any more: Close, not a Back to
  // a screen whose account is already closed (#281).
  await expect(popup.getByRole('button', { name: 'Back' })).toHaveCount(0);
  await Promise.all([
    popup.waitForEvent('close'),
    popup
      .getByRole('button', { name: 'Close' })
      .click()
      .catch((e) => {
        if (!/closed/.test(String(e))) throw e; // the click closes the window
      }),
  ]);
});

test.describe('in Safari (#75 day 8)', () => {
  test.use({
    userAgent:
      'Mozilla/5.0 (iPhone; CPU iPhone OS 27_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.2 Mobile/15E148 Safari/604.1',
  });

  test('the user is told once that Safari signs them out of unused sites', async ({
    page,
    pages,
  }) => {
    const signer = await openApp(page, pages);
    await signUp(page, signer);
    // The dot on the avatar, then the notice in the Accounts tab.
    await expect(signer.getByRole('button', { name: /Open Nostr profile/ })).toBeVisible();
    await signer.getByRole('button', { name: /Open Nostr profile/ }).click();
    const notice = signer.getByText(/Safari signs you out of sites when you quit it/);
    await expect(notice).toBeVisible();
    await snap(page, 'safari notice');
    await signer.getByRole('button', { name: 'Got it' }).click();
    await expect(notice).toHaveCount(0);
    // Once: not again on the next visit to the tab.
    await signer.getByRole('button', { name: 'Close' }).first().click();
    await signer.getByRole('button', { name: /Open Nostr profile/ }).click();
    await expect(signer.getByRole('button', { name: 'Log out' }).first()).toBeVisible();
    await expect(notice).toHaveCount(0);
  });
});

test('a sign-in the browser forgot (Safari quit) shows "Sign in again"; a first visit shows "Sign in"', async ({
  page,
  pages,
}) => {
  let signer = await openApp(page, pages);
  await expect(signer.getByRole('button', { name: 'Sign in', exact: true })).toBeVisible();
  // The page remembers a sign-in through the signer; the signer's own data is gone.
  await page.evaluate(() =>
    localStorage.setItem(
      'nostr-bridge:session',
      JSON.stringify({ pubkey: 'ab'.repeat(32), mode: 'iframe' })
    )
  );
  await page.reload();
  signer = await openApp(page, pages);
  await expect(signer.getByRole('button', { name: 'Sign in again' })).toBeVisible({
    timeout: 15000,
  });
  // The signer found nothing to restore and said so (#277): the page is signed
  // out and the widget is button-sized at once, not after the bridge's 10 s wait.
  await expect.poll(() => page.evaluate(() => window.auth.at(-1)), { timeout: 4000 }).toBeNull();
  await expect
    .poll(() => page.locator('#nostr-signer-container').evaluate((el) => el.offsetWidth), {
      timeout: 4000,
    })
    .toBeGreaterThan(120);
});

// A restored tab (Safari after a quit, sometimes Chrome) reloads the frame at
// its earlier address, from before the sign-in: no returning= or provider=.
// The bridge says it again once the signer is up (#277).
async function staleFrameAddress(page) {
  await page.route(`${SECURE_BUNKER}/nostr-bridge.js`, async (route) => {
    const body = readFileSync(new URL('../nostr-bridge.js', import.meta.url), 'utf8');
    const patched = body.replace(
      'Object.assign(pageParams(), frameReturning, signInParams())',
      'Object.assign(pageParams(), signInParams())'
    );
    if (patched === body) throw new Error('bridge patch did not apply');
    await route.fulfill({ body: patched, contentType: 'text/javascript' });
  });
}

test('a frame reloaded at a stale address still says "Sign in again" (#277)', async ({
  page,
  pages,
}) => {
  await staleFrameAddress(page);
  let signer = await openApp(page, pages);
  await expect(signer.getByRole('button', { name: 'Sign in', exact: true })).toBeVisible();
  await page.evaluate(() =>
    localStorage.setItem(
      'nostr-bridge:session',
      JSON.stringify({ pubkey: 'ab'.repeat(32), mode: 'iframe' })
    )
  );
  await page.reload();
  signer = await openApp(page, pages);
  await expect(signer.getByRole('button', { name: 'Sign in again' })).toBeVisible({
    timeout: 15000,
  });
});

test.describe('a remembered provider in Safari (#149)', () => {
  test.use({
    userAgent:
      'Mozilla/5.0 (iPhone; CPU iPhone OS 27_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.2 Mobile/15E148 Safari/604.1',
  });
  const remembered = (page) => page.evaluate(() => localStorage.getItem('nostr-bridge:provider'));

  test('"Continue with Google" signs in with one tap; "Other" opens the panel; log out forgets it', async ({
    page,
    pages,
  }) => {
    let signer = await openApp(page, pages);
    await signUp(page, signer);
    const first = await pubkey(page);
    await expect.poll(() => remembered(page)).toBe('google');

    await logOut(page, signer);
    await expect.poll(() => remembered(page)).toBeNull();

    // As after Safari quit: the page remembers the provider, the widget has no sign-in.
    await page.evaluate(() => localStorage.setItem('nostr-bridge:provider', 'google'));
    await page.reload();
    signer = await openApp(page, pages);
    await expect(signer.getByRole('button', { name: 'Continue with Google' })).toBeVisible({
      timeout: 15000,
    });
    await snap(page, 'continue with google');

    // "Other": Web3Auth's panel, as usual.
    await signer.getByRole('button', { name: 'Other ways to sign in' }).click();
    const panel = signer.getByRole('dialog', { name: 'Web3Auth sign-in' });
    await expect(panel).toBeVisible();
    await panel.getByRole('button', { name: 'Close panel' }).click();
    await expect(signer.getByRole('button', { name: 'Continue with Google' })).toBeVisible();

    // The provider's own window straight away: no panel.
    await signer.getByRole('button', { name: 'Continue with Google' }).click();
    await expect.poll(() => pubkey(page), { timeout: 15000 }).toBe(first);
    await expect(panel).toHaveCount(0);
  });

  test('a frame reloaded at a stale address still offers "Continue with Google" (#277)', async ({
    page,
    pages,
  }) => {
    await staleFrameAddress(page);
    let signer = await openApp(page, pages);
    await signUp(page, signer);
    const first = await pubkey(page);
    await expect.poll(() => remembered(page)).toBe('google');
    await logOut(page, signer);
    await page.evaluate(() => localStorage.setItem('nostr-bridge:provider', 'google'));
    await page.reload();
    signer = await openApp(page, pages);
    const button = signer.getByRole('button', { name: 'Continue with Google' });
    await expect(button).toBeVisible({ timeout: 15000 });
    await button.click();
    await expect.poll(() => pubkey(page), { timeout: 15000 }).toBe(first);
  });
});

test('other browsers never tell the page the provider (#149)', async ({ page, pages }) => {
  const signer = await openApp(page, pages);
  await signUp(page, signer);
  expect(await page.evaluate(() => localStorage.getItem('nostr-bridge:provider'))).toBeNull();
});

test.describe('a page with a Nostr extension', () => {
  // The site is on the signer's origin here: the extension in the top page only.
  test.beforeEach(async ({ context }) => {
    await context.addInitScript((pk) => {
      if (window.top !== window) return;
      window.extensionCalls = [];
      window.nostr = {
        async getPublicKey() {
          window.extensionCalls.push('getPublicKey');
          return pk;
        },
        async signEvent(event) {
          return { ...event, pubkey: pk, id: '1'.repeat(64), sig: '2'.repeat(128) };
        },
      };
    }, PUBKEY);
  });

  test('login() opens the panel, and "Browser extension" under it signs in with the extension', async ({
    page,
    pages,
  }) => {
    const signer = await openApp(page, pages);
    await expect.poll(() => pubkey(page), { timeout: 15000 }).not.toBeNull();
    await page.evaluate(() => NostrBridge.logout());
    await expect.poll(() => pubkey(page)).toBeNull();
    await expect(signer.getByRole('button', { name: 'Sign in', exact: true })).toBeVisible();

    await page.evaluate(() => NostrBridge.login());
    await expect(signer.getByRole('dialog', { name: 'Web3Auth sign-in' })).toBeVisible();
    await snap(page, 'panel with the extension under it');
    await signer.getByRole('button', { name: /Browser extension/ }).click();
    await expect.poll(() => pubkey(page), { timeout: 15000 }).toBe(PUBKEY);
    expect(await page.evaluate(() => window.extensionCalls)).toContain('getPublicKey');
  });
});

test.describe('use my own signer (#72)', () => {
  const OWN = `${OWN_SIGNER_ORIGIN}/nostr-shard-signer`;
  const frameSrc = (page) => page.locator('#nostr-signer-iframe').getAttribute('src');

  test("the link under the panel switches the site to the user's signer, and back", async ({
    page,
    pages,
  }) => {
    let signer = await openApp(page, pages);
    await signer.getByRole('button', { name: 'Sign in', exact: true }).click();
    await expect(signer.getByRole('dialog', { name: 'Web3Auth sign-in' })).toBeVisible();
    await signer.getByRole('button', { name: 'Use my own signer' }).click();
    await expect(signer.getByRole('heading', { name: 'Use your own signer' })).toBeVisible();
    await snap(page, 'own signer form');

    // Checked in the widget first; the same signer is refused.
    await signer.getByLabel('Your signer’s address').fill('http://own-signer.test');
    await signer.getByRole('button', { name: 'Use it' }).click();
    await expect(signer.getByText('Your signer needs an https:// address.')).toBeVisible();

    const reloaded = page.waitForEvent('load');
    // Without https://, as people type it: the widget adds it.
    await signer.getByLabel('Your signer’s address').fill(OWN.replace('https://', ''));
    await signer.getByRole('button', { name: 'Use it' }).click();
    await reloaded;
    expect(await page.evaluate(() => localStorage.getItem('nostr-bridge:signer'))).toBe(OWN);

    // The bridge frames the user's signer, flagged, without the site's clientId.
    signer = await openApp(page, pages);
    await expect.poll(() => frameSrc(page)).toContain(`${OWN}/signer.html`);
    const src = new URL(await frameSrc(page));
    expect(src.searchParams.get('ownSigner')).toBe('1');
    expect(src.searchParams.get('clientId')).toBeNull();

    // The bridge's bar says whose signer this is.
    const bar = page.locator('#nostr-signer-own');
    await expect(bar).toContainText('Signer: own-signer.test');
    await snap(page, 'own signer bar');

    // Its own sign-in panel offers the way back.
    await signer.getByRole('button', { name: 'Sign in', exact: true }).click();
    await expect(signer.getByRole('dialog', { name: 'Web3Auth sign-in' })).toBeVisible();
    const back = page.waitForEvent('load');
    await signer.getByRole('button', { name: 'Use this site’s signer' }).click();
    await back;
    expect(await page.evaluate(() => localStorage.getItem('nostr-bridge:signer'))).toBeNull();
    await openApp(page, pages);
    await expect.poll(() => frameSrc(page)).toContain(`${SECURE_BUNKER}/signer.html`);
  });
});

test.describe('a chosen signer that does not answer (#72)', () => {
  test.use({
    bridgePatch: { from: 'OWN_SIGNER_HELLO_MS = 15000', to: 'OWN_SIGNER_HELLO_MS = 1500' },
  });

  test("the bridge forgets it and goes back to the site's signer", async ({ page, pages }) => {
    await openApp(page, pages);
    await page.evaluate(() => localStorage.setItem('nostr-bridge:signer', 'https://gone.test'));
    await openApp(page, pages); // frames https://gone.test, which never answers
    await expect
      .poll(
        () =>
          page.evaluate(() => localStorage.getItem('nostr-bridge:signer')).catch(() => 'reloading'),
        {
          timeout: 10000,
        }
      )
      .toBeNull();
    // After the reload, the site's signer again.
    await openApp(page, pages);
    await expect
      .poll(() => page.locator('#nostr-signer-iframe').getAttribute('src'))
      .toContain(`${SECURE_BUNKER}/signer.html`);
  });
});

test.describe("the user's own signer on a shared browser (#72)", () => {
  test("logging out of it, or \"Use site's\" in the bridge's bar, goes back to the site's signer", async ({
    page,
    pages,
  }) => {
    const OWN = `${OWN_SIGNER_ORIGIN}/nostr-shard-signer`;
    const frameSrc = () => page.locator('#nostr-signer-iframe').getAttribute('src');
    await openApp(page, pages);
    await page.evaluate((own) => localStorage.setItem('nostr-bridge:signer', own), OWN);
    let signer = await openApp(page, pages);
    await expect.poll(frameSrc).toContain(`${OWN}/signer.html`);

    // Signed in through it, then logged out: the choice ends.
    await signUp(page, signer);
    await expect(page.locator('#nostr-signer-own')).toBeHidden(); // behind the avatar
    const reloaded = page.waitForEvent('load');
    await expect(async () => {
      await openPanel(signer);
      await signer.getByRole('button', { name: 'Log out' }).first().click({ timeout: 1000 });
    }).toPass({ timeout: 15000 });
    await reloaded; // the bridge goes back to the site's signer
    expect(await page.evaluate(() => localStorage.getItem('nostr-bridge:signer'))).toBeNull();
    await openApp(page, pages);
    await expect.poll(frameSrc).toContain(`${SECURE_BUNKER}/signer.html`);

    // The bar's "Use site's", whatever the chosen signer does.
    await page.evaluate((own) => localStorage.setItem('nostr-bridge:signer', own), OWN);
    signer = await openApp(page, pages);
    await expect(page.locator('#nostr-signer-own')).toBeVisible();
    const back = page.waitForEvent('load');
    await page.locator('#nostr-signer-own').getByRole('button', { name: "Use site's" }).click();
    await back;
    expect(await page.evaluate(() => localStorage.getItem('nostr-bridge:signer'))).toBeNull();
  });
});
