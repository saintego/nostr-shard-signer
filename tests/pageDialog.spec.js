// A page's modal <dialog> makes the rest of the page inert, the widget too:
// while the signer asks something, the widget goes above it (#257), also when the
// dialog is inside a shadow root (#317).
import { BUNKER, bridgePage, expect, LOCAL_APP, test, waitForAuth } from './fixtures.js';

test.withExtension();

const container = (page) => page.locator('#nostr-signer-container');
const signer = (page) => page.frameLocator('#nostr-signer-iframe');
// The widget asks itself, or (shared sign-in, VITE_POPUP_CONFIRM=always) offers
// to review the question in a popup.
const approve = (page) =>
  signer(page)
    .locator('#view-confirm .str-filled')
    .first()
    .or(signer(page).locator('#review-request'));

/** Answers through the widget: Approve there, or Review and then close the popup. */
async function answer(page) {
  const review = await signer(page).locator('#review-request').count();
  if (!review) return approve(page).click();
  const popup = page.waitForEvent('popup');
  await approve(page).click();
  await (await popup).close();
}
const onTop = (page) => container(page).evaluate((el) => el.matches(':modal'));

/** The page opens a modal dialog of its own. */
const openPageDialog = (page) =>
  page.evaluate(() => {
    const d = document.createElement('dialog');
    d.id = 'page-dialog';
    d.innerHTML = '<p>Chat</p><button>Close</button>';
    document.body.appendChild(d);
    d.showModal();
  });

/** Asks for an app key, which the signer confirms with the user. */
const askForKey = (page) =>
  page.evaluate(() => {
    window.keyAnswer = window.nostr.evolustr.getWrapKey().then(
      () => 'key',
      (e) => `error: ${e.message}`
    );
  });

/** The element a click at the widget's centre lands on. */
const hit = (page) =>
  container(page).evaluate((el) => {
    const r = el.getBoundingClientRect();
    return document.elementFromPoint(r.x + r.width / 2, r.y + r.height / 2)?.id;
  });

test.beforeEach(async ({ page, pages }) => {
  pages.set('/', bridgePage);
  await page.goto(`${LOCAL_APP}/`);
  await page.evaluate((bunkerOrigin) => NostrBridge.init({ bunkerOrigin }), BUNKER);
  await waitForAuth(page, true);
  await expect(container(page)).toHaveCSS('width', '48px');
});

test("a question asked under the page's open dialog can be answered", async ({ page }) => {
  await openPageDialog(page);
  await askForKey(page);
  await expect(approve(page)).toBeEnabled({ timeout: 5000 });
  expect(await onTop(page)).toBe(true);
  expect(await hit(page)).toBe('nostr-signer-iframe');
  await answer(page);
  expect(await page.evaluate(() => window.keyAnswer)).toMatch(/^(key|error: .*)$/);
  // Then a plain box again; the page's dialog is still open.
  await expect.poll(() => onTop(page)).toBe(false);
  expect(await page.locator('#page-dialog').evaluate((d) => d.matches(':modal'))).toBe(true);
});

test('a dialog the page opens while the question waits goes under the widget', async ({ page }) => {
  await askForKey(page);
  await expect(approve(page)).toBeVisible();
  expect(await onTop(page)).toBe(false); // no page dialog: the page stays usable
  await openPageDialog(page);
  await expect.poll(() => onTop(page)).toBe(true);
  await expect(approve(page)).toBeEnabled({ timeout: 5000 });
  expect(await hit(page)).toBe('nostr-signer-iframe');
});

test('Escape leaves the widget where it is', async ({ page }) => {
  await openPageDialog(page);
  await askForKey(page);
  await expect.poll(() => onTop(page)).toBe(true);
  await page.keyboard.press('Escape');
  await expect(container(page)).toBeVisible();
  await expect(approve(page)).toBeVisible();
});

/**
 * The page opens a modal dialog inside a shadow root, `depth` roots deep, as
 * web components do. `window.shadowDialogs` keeps them, the last one on top.
 */
const openShadowDialog = (page, { depth = 1, mode = 'open' } = {}) =>
  page.evaluate(
    ({ depth, mode }) => {
      let parent = document.body;
      for (let i = 0; i < depth; i++) {
        const host = parent.appendChild(document.createElement('div'));
        parent = host.attachShadow({ mode });
      }
      const d = parent.appendChild(document.createElement('dialog'));
      d.innerHTML = '<p>Delete this post?</p><button>Delete</button>';
      d.showModal();
      window.shadowDialogs = [...(window.shadowDialogs ?? []), d];
    },
    { depth, mode }
  );
const closeLastDialog = (page) => page.evaluate(() => window.shadowDialogs.pop().close());

/** The question is on top, can be answered, and the widget is a plain box after. */
async function expectAnswerable(page) {
  await expect.poll(() => onTop(page)).toBe(true);
  await expect.poll(() => hit(page)).toBe('nostr-signer-iframe');
  await expect(approve(page)).toBeEnabled({ timeout: 5000 });
  await answer(page);
  expect(await page.evaluate(() => window.keyAnswer)).toMatch(/^(key|error: .*)$/);
  await expect.poll(() => onTop(page)).toBe(false);
  await expect(container(page)).toHaveAttribute('open', '');
}

for (const [name, options] of [
  ['a shadow root', {}],
  ['nested shadow roots', { depth: 3 }],
  ['a closed shadow root', { mode: 'closed' }],
]) {
  test(`the widget goes above an open dialog in ${name}`, async ({ page }) => {
    await openShadowDialog(page, options);
    await askForKey(page);
    await expectAnswerable(page);
    // The page's dialog is still open.
    expect(await page.evaluate(() => window.shadowDialogs[0].matches(':modal'))).toBe(true);
  });

  test(`and above one in ${name} that opens after the question`, async ({ page }) => {
    await askForKey(page);
    await expect(approve(page)).toBeVisible();
    expect(await onTop(page)).toBe(false);
    await openShadowDialog(page, options);
    await expectAnswerable(page);
  });
}

test('the widget goes above a dialog and its confirmation', async ({ page }) => {
  await openShadowDialog(page);
  await openShadowDialog(page, { depth: 2 });
  await askForKey(page);
  await expectAnswerable(page);
});

test('and above a confirmation that opens once the widget is on top', async ({ page }) => {
  await openShadowDialog(page);
  await askForKey(page);
  await expect.poll(() => onTop(page)).toBe(true);
  await openShadowDialog(page, { depth: 2 });
  await expectAnswerable(page);
});

test('it stays above the dialog when only the confirmation closes, then is a plain box', async ({
  page,
}) => {
  await openShadowDialog(page);
  await openShadowDialog(page, { depth: 2 });
  await askForKey(page);
  await expect.poll(() => onTop(page)).toBe(true);
  await closeLastDialog(page);
  await page.waitForTimeout(600); // a few checks
  expect(await onTop(page)).toBe(true);
  expect(await hit(page)).toBe('nostr-signer-iframe');
  await closeLastDialog(page);
  await expect.poll(() => onTop(page)).toBe(false);
  await expect(approve(page)).toBeVisible(); // the question still waits
});

test('the iframe keeps its document, and settles on top', async ({ page }) => {
  let loads = 0;
  await askForKey(page);
  await expect(approve(page)).toBeVisible();
  page.on('framenavigated', () => loads++);
  await page.evaluate(() => {
    window.closes = 0;
    document
      .getElementById('nostr-signer-container')
      .addEventListener('close', () => window.closes++);
  });
  await openShadowDialog(page);
  await expect.poll(() => onTop(page)).toBe(true);
  await page.waitForTimeout(1000); // a few checks
  expect(loads).toBe(0);
  // Raised once: raising again would take the focus from the question.
  expect(await page.evaluate(() => window.closes)).toBeLessThanOrEqual(1);
});

test('something of the page over the widget, or no pointer events, is no dialog', async ({
  page,
}) => {
  await askForKey(page);
  await expect(approve(page)).toBeVisible();
  await page.evaluate(() => {
    const cover = document.body.appendChild(document.createElement('div'));
    cover.style.cssText = 'position: fixed; inset: 0; z-index: 9000;';
    document.body.style.pointerEvents = 'none';
  });
  await page.waitForTimeout(600); // a few checks
  expect(await onTop(page)).toBe(false);
});
