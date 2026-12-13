// A page's modal <dialog> makes the rest of the page inert, the widget too:
// while the signer asks something, the widget goes above it (#257).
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
