// Settings, what a site may do (#295): one Allow / Ask / Deny per group, Mixed
// when its kinds differ, each group unpacked on demand, and changing what other
// apps wrote shown as always asking.
import { clickGuarded, expect, panelReady, SHARED_SIGN_IN, test } from './fixtures.js';
import { signInShared } from './signInShared.ts';

const userKey = Buffer.from('11'.repeat(32), 'hex');
const SHOTS = process.env.SETTINGS_SHOTS; // a folder: screenshots in both themes

test.skip(!SHARED_SIGN_IN, 'needs shared sign-in in the build');

test('groups, Mixed, each kind, and what always asks', async ({ context, page, pages }) => {
  const signer = await signInShared({ context, page, pages }, userKey);
  await signer.getByRole('button', { name: /^Open Nostr profile/ }).click();
  await panelReady(page);
  await signer.getByRole('tab', { name: 'Settings' }).click();

  // Posting: new posts allowed by default, changes and deletions not set: Mixed.
  const posting = signer.locator('[data-group="posting"]');
  await expect(posting.getByText('Mixed')).toBeVisible();
  await expect(
    posting.getByRole('group', { name: 'Posting' }).getByRole('button', { pressed: true })
  ).toHaveCount(0);
  // What other apps wrote: shown, can't be changed.
  const others = posting.getByRole('group', { name: 'Change what other apps wrote' });
  await expect(others.getByRole('button', { name: 'Allow' })).toBeDisabled();
  await expect(others.getByRole('button', { name: 'Ask' })).toHaveAttribute('aria-pressed', 'true');
  await expect(posting.getByText('Always asks.')).toBeVisible();

  // Lists: Not set says what happens now.
  const lists = signer.locator('[data-group="lists"]');
  await expect(lists.getByText('Not set: asks the first time.')).toBeVisible();
  // Deny for the whole group, then one kind back to Ask: the group is Mixed.
  // Guarded buttons (#323): scrolled into view first, as a user does.
  await clickGuarded(
    lists.getByRole('group', { name: 'Lists and app data' }).getByRole('button', { name: 'Deny' })
  );
  await expect(
    lists.getByRole('group', { name: 'Lists and app data' }).getByRole('button', { name: 'Deny' })
  ).toHaveAttribute('aria-pressed', 'true');
  await lists.getByRole('button', { name: 'Each kind' }).click();
  await clickGuarded(
    lists.getByRole('group', { name: 'Bookmarks: add new' }).getByRole('button', { name: 'Ask' })
  );
  await expect(lists.getByText('Mixed')).toBeVisible();
  // Picking the group's choice sets all its kinds again.
  await clickGuarded(
    lists.getByRole('group', { name: 'Lists and app data' }).getByRole('button', { name: 'Deny' })
  );
  await expect(lists.getByText('Mixed')).toHaveCount(0);
  await expect(
    lists.getByRole('group', { name: 'Bookmarks: add new' }).getByRole('button', { name: 'Deny' })
  ).toHaveAttribute('aria-pressed', 'true');

  // Chats on a site that isn't trusted: Allow only in the popup's question.
  const chats = signer.locator('[data-group="chats"]');
  await expect(
    chats.getByRole('group', { name: /^Private chats/ }).getByRole('button', { name: 'Allow' })
  ).toHaveCount(0);

  // Every group unpacked at once.
  await signer.getByRole('checkbox', { name: 'Show each kind for every group' }).check();
  await expect(chats.getByRole('group', { name: 'Read messages' })).toBeVisible();

  if (SHOTS) {
    const frame = page.locator('#nostr-signer-container');
    await frame.screenshot({ path: `${SHOTS}/settings-light.png` });
    await page.evaluate(() =>
      (
        window as unknown as { NostrBridge: { setTheme: (t: string) => void } }
      ).NostrBridge.setTheme('dark')
    );
    await page.waitForTimeout(500);
    await frame.screenshot({ path: `${SHOTS}/settings-dark.png` });
  }
});
