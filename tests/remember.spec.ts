// "Don't ask again" for a kind of event (#257): per site and identity, only where
// the kind is all the prompt is about.
import { getPublicKey } from 'nostr-tools/pure';
import { kindRequest } from '../bunker/src/lib/remember.ts';
import { expect, SHARED_SIGN_IN, test } from './fixtures.js';
import { signInShared } from './signInShared.ts';

const userKey = Buffer.from('33'.repeat(32), 'hex');
const USER = getPublicKey(userKey);
const user = { pubkey: USER, usedElsewhere: false, strict: false };
const params = (kind: unknown) => [JSON.stringify({ kind, tags: [], content: '' })];

test('offered for ordinary kinds, ticked only for an account used on one site', () => {
  expect(kindRequest(params(450), 'not-allowlisted', user)).toEqual({
    pubkey: USER,
    what: 450,
    preselected: true,
  });
  expect(
    kindRequest(params(22242), 'not-allowlisted', { ...user, strict: true })?.preselected
  ).toBe(false);
});

test('not offered where it must ask again, or would ask again anyway', () => {
  expect(kindRequest(params(30443), 'not-last-writer', user)).toBeUndefined();
  for (const kind of [13, 9734, 9001, 10000, 30000, '450', 1.5])
    expect(kindRequest(params(kind), 'not-allowlisted', user), String(kind)).toBeUndefined();
  const elsewhere = { ...user, usedElsewhere: true, strict: true };
  expect(kindRequest(params(30443), 'not-allowlisted', elsewhere)).toBeUndefined();
  expect(kindRequest(params(450), 'not-allowlisted', elsewhere)).toBeDefined();
  expect(kindRequest(['not json'], 'not-allowlisted', user)).toBeUndefined();
});

test.describe('in the widget', () => {
  test.skip(!SHARED_SIGN_IN, 'needs shared sign-in in the build');

  test('a ticked kind signs without asking, until Settings turns it off', async ({
    context,
    page,
    pages,
  }) => {
    const signer = await signInShared({ context, page, pages }, userKey);
    const sign = (kind: number) =>
      page.evaluate(
        (k) =>
          // biome-ignore lint/suspicious/noExplicitAny: window.nostr
          (window as any).nostr
            .signEvent({ kind: k, created_at: 1, tags: [], content: 'x' })
            .then((e: { kind: number }) => e.kind)
            .catch((e: Error) => `error: ${e.message}`),
        kind
      );
    const review = async () => {
      const opened = page.waitForEvent('popup');
      await signer.getByRole('button', { name: /^Review this request/ }).click();
      return opened;
    };
    const answer = async (popup: Awaited<ReturnType<typeof review>>, name: string) =>
      Promise.all([
        popup.waitForEvent('close'),
        popup
          .getByRole('button', { name })
          .click()
          .catch(() => {}),
      ]);

    // Two wait at once: the first one's answer covers the second.
    const both = Promise.all([sign(450), sign(450)]);
    const popup = await review();
    const always = popup.getByRole('checkbox', {
      name: 'Don’t ask again on this site: Events of kind 450',
    });
    await expect(always).not.toBeChecked(); // the account works on several sites
    await always.check();
    await answer(popup, 'Approve');
    expect(await both).toEqual([450, 450]);
    expect(await sign(450)).toBe(450);

    // Another kind still asks.
    const other = sign(451);
    await answer(await review(), 'Reject');
    expect(await other).toMatch(/^error: /);

    await signer.getByRole('button', { name: 'Open Nostr profile' }).click();
    await signer.getByRole('tab', { name: 'Settings' }).click();
    const setting = signer.getByRole('checkbox', { name: 'Events of kind 450' });
    // The widget's size is animated: a click on the way can miss.
    await expect(async () => {
      await setting.click({ timeout: 1000 });
      await expect(setting).toHaveCount(0, { timeout: 500 });
    }).toPass({ timeout: 15000 });
    const again = sign(450);
    await answer(await review(), 'Reject');
    expect(await again).toMatch(/^error: /);
  });
});
