// "Read private chats without asking" (#252): chat content only, per site and
// identity, and never without the user's choice.
import type { Page } from '@playwright/test';
import * as nip44 from 'nostr-tools/nip44';
import { finalizeEvent, generateSecretKey, getEventHash, getPublicKey } from 'nostr-tools/pure';
import { isChatContent, isSealRequest } from '../bunker/src/lib/chatAccess.ts';
import { expect, SHARED_SIGN_IN, test } from './fixtures.js';
import { signInShared } from './signInShared.ts';

const userKey = Buffer.from('11'.repeat(32), 'hex');
const USER = getPublicKey(userKey);
const friendKey = Buffer.from('22'.repeat(32), 'hex');
const FRIEND = getPublicKey(friendKey);

const rumor = (pubkey: string, kind = 14, content = 'hi') => {
  const event = { kind, created_at: 1, tags: [['p', USER]], content, pubkey };
  return { ...event, id: getEventHash(event) };
};
const encrypt = (from: Uint8Array, to: string, text: string) =>
  nip44.encrypt(text, nip44.getConversationKey(from, to));
const sealOf = (from: Uint8Array, content: string) =>
  finalizeEvent({ kind: 13, created_at: 1, tags: [], content }, from);

test.describe('isChatContent', () => {
  test('a signed seal, and a message written by the peer', () => {
    expect(isChatContent(JSON.stringify(sealOf(friendKey, 'x')), 'f'.repeat(64))).toBe(true);
    expect(isChatContent(JSON.stringify(rumor(FRIEND)), FRIEND)).toBe(true);
  });

  test('nothing else', () => {
    const seal = sealOf(friendKey, 'x');
    const not = [
      'a secret key',
      'null',
      JSON.stringify({ ...JSON.parse(JSON.stringify(seal)), sig: '0'.repeat(128) }), // unsigned seal
      JSON.stringify(rumor(USER)), // not written by the peer
      JSON.stringify(rumor(FRIEND, 30078)), // not a chat kind
      JSON.stringify({ ...rumor(FRIEND), id: '0'.repeat(64) }),
      JSON.stringify([['p', FRIEND]]), // private list entries
    ];
    for (const text of not) expect(isChatContent(text, FRIEND), text).toBe(false);
  });
});

test('only a seal without tags is a seal', () => {
  const ask = (event: object) => isSealRequest('sign_event', [JSON.stringify(event)]);
  expect(ask({ kind: 13, tags: [], content: 'x' })).toBe(true);
  expect(ask({ kind: 13, tags: [['p', FRIEND]], content: 'x' })).toBe(false);
  expect(ask({ kind: 1, tags: [], content: 'x' })).toBe(false);
});

test.describe('in the widget', () => {
  test.skip(!SHARED_SIGN_IN, 'needs shared sign-in in the build');

  test('one approval lets the site read chats, and nothing else', async ({
    context,
    page,
    pages,
  }) => {
    const signer = await signInShared({ context, page, pages }, userKey);
    const ask = (peer: string, ciphertext: string) =>
      page.evaluate(
        ([p, c]) =>
          // biome-ignore lint/suspicious/noExplicitAny: window.nostr
          (window as any).nostr.nip44.decrypt(p, c).catch((e: Error) => `error: ${e.message}`),
        [peer, ciphertext]
      );

    // Two gift wraps wait at once: the first one's approval covers the second.
    const wrapped = () => {
      const wrapKey = generateSecretKey();
      const seal = JSON.stringify(sealOf(friendKey, encrypt(friendKey, USER, 'sealed')));
      return { peer: getPublicKey(wrapKey), text: encrypt(wrapKey, USER, seal), seal };
    };
    const [a, b] = [wrapped(), wrapped()];
    const answers = Promise.all([ask(a.peer, a.text), ask(b.peer, b.text)]);
    const reviewOpened = page.waitForEvent('popup');
    await signer.getByRole('button', { name: /^Review this request/ }).click();
    const review = await reviewOpened;
    // The chats group's question (#272), in the popup: this isn't the account's own site.
    await expect(review.getByRole('heading')).toHaveText(
      'Let localhost:4173 read all your private chats, also those from other sites, and send messages as you to anyone?'
    );
    await Promise.all([
      review.waitForEvent('close'),
      review
        .getByRole('button', { name: 'Allow', exact: true })
        .click()
        .catch(() => {}),
    ]);
    expect(await answers).toEqual([a.seal, b.seal]);

    // From now on without asking, also a message inside a seal.
    const message = JSON.stringify(rumor(FRIEND));
    expect(await ask(FRIEND, encrypt(friendKey, USER, message))).toBe(message);

    // Sending: a seal is signed without asking too.
    const seal = await page.evaluate(
      // biome-ignore lint/suspicious/noExplicitAny: window.nostr
      () => (window as any).nostr.signEvent({ kind: 13, created_at: 1, tags: [], content: 'x' })
    );
    expect(seal).toMatchObject({ kind: 13, pubkey: USER });

    // Data the user encrypted to themselves still asks, with its warning (#63).
    const own = ask(USER, encrypt(userKey, USER, 'the key to another app'));
    const ownReviewOpened = page.waitForEvent('popup');
    await signer.getByRole('button', { name: /^Review this request/ }).click();
    const ownReview = await ownReviewOpened;
    await expect(
      ownReview.getByText("This can be the key to another app's private data")
    ).toBeVisible();
    await Promise.all([
      ownReview.waitForEvent('close'),
      ownReview
        .getByRole('button', { name: 'Reject' })
        .click()
        .catch(() => {}),
    ]);
    expect(await own).toMatch(/^error: /);
  });

  test('after “Ask each time”, a request offers “Allow all” for its group (#279)', async ({
    context,
    page,
    pages,
  }) => {
    const signer = await signInShared({ context, page, pages }, userKey);
    const ask = (peer: string, ciphertext: string) =>
      page.evaluate(
        ([p, c]) =>
          // biome-ignore lint/suspicious/noExplicitAny: window.nostr
          (window as any).nostr.nip44.decrypt(p, c).catch((e: Error) => `error: ${e.message}`),
        [peer, ciphertext]
      );
    const message = () => {
      const text = JSON.stringify(rumor(FRIEND));
      return { text, cipher: encrypt(friendKey, USER, text) };
    };
    const review = async () => {
      const opened = page.waitForEvent('popup');
      await signer.getByRole('button', { name: /^Review this request/ }).click();
      return opened;
    };
    const click = (popup: Page, name: string | RegExp) =>
      Promise.all([
        popup.waitForEvent('close'),
        popup
          .getByRole('button', { name, exact: typeof name === 'string' })
          .click()
          .catch(() => {}),
      ]);

    // The group's question: "Ask each time" lets this one through.
    const first = message();
    const firstAnswer = ask(FRIEND, first.cipher);
    await click(await review(), 'Ask each time');
    expect(await firstAnswer).toBe(first.text);

    // The next one asks on its own, and offers Allow for the whole group.
    const second = message();
    const secondAnswer = ask(FRIEND, second.cipher);
    const prompt = await review();
    await expect(prompt.getByRole('button', { name: 'Approve' })).toBeVisible();
    await click(prompt, 'Allow all: Private chats (NIP-17)');
    expect(await secondAnswer).toBe(second.text);

    // From now on without asking.
    const third = message();
    expect(await ask(FRIEND, third.cipher)).toBe(third.text);

    // A request that always asks has no group: no "Allow all".
    const own = ask(USER, encrypt(userKey, USER, 'the key to another app'));
    const ownReview = await review();
    await expect(ownReview.getByRole('button', { name: 'Reject' })).toBeVisible();
    await expect(ownReview.getByRole('button', { name: /^Allow all/ })).toHaveCount(0);
    await click(ownReview, 'Reject');
    expect(await own).toMatch(/^error: /);
  });
});
