// "Read private chats without asking" (#252): chat content only, per site and
// identity, and never without the user's choice.
import * as nip44 from 'nostr-tools/nip44';
import { finalizeEvent, generateSecretKey, getEventHash, getPublicKey } from 'nostr-tools/pure';
import { isChatContent, isMarmotDeviceRequest, isSealRequest } from '../bunker/src/lib/chatAccess.ts';
import { bridgePage, expect, LOCAL_APP, SECURE_BUNKER, SHARED_SIGN_IN, test } from './fixtures.js';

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

test('only Marmot\'s own device proof and key package set up a device', () => {
  const ask = (event: object) => isMarmotDeviceRequest('sign_event', [JSON.stringify(event)]);
  const content = 'Authorize this MLS leaf key for my Marmot account';
  const tags = [['d', 'marmot.account-identity-proof.v2']];
  expect(ask({ kind: 450, tags, content })).toBe(true);
  expect(ask({ kind: 30443, tags: [['d', 'x']], content: '' })).toBe(true);
  expect(ask({ kind: 450, tags, content: 'something else' })).toBe(false);
  expect(ask({ kind: 450, tags: [], content })).toBe(false);
  expect(ask({ kind: 1, tags, content })).toBe(false);
});

test.describe('in the widget', () => {
  test.skip(!SHARED_SIGN_IN, 'needs shared sign-in in the build');

  test('one approval lets the site read chats, and nothing else', async ({ context, page, pages }) => {
    await context.addInitScript(() =>
      window.addEventListener('message', (e) => {
        if (e.data?.type === 'NSS_GLOBAL_REQUEST')
          (window as unknown as Record<string, unknown>).lastRequest = e.data;
      })
    );
    pages.set('/', bridgePage);
    await page.goto(`${LOCAL_APP}/`);
    await page.evaluate(
      // biome-ignore lint/suspicious/noExplicitAny: the bridge's globals
      (bunkerOrigin) => (window as any).NostrBridge.init({ bunkerOrigin, signInUi: 'buttons' }),
      SECURE_BUNKER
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
        identities: [{ secretKey: userKey.toString('hex'), pubkey: USER, label: null }],
        active: USER,
      }
    );
    const ask = (peer: string, ciphertext: string) =>
      page.evaluate(
        // biome-ignore lint/suspicious/noExplicitAny: window.nostr
        ([p, c]) => (window as any).nostr.nip44.decrypt(p, c).catch((e: Error) => `error: ${e.message}`),
        [peer, ciphertext]
      );
    await expect
      // biome-ignore lint/suspicious/noExplicitAny: window.nostr
      .poll(() => page.evaluate(() => (window as any).nostr.getPublicKey().catch(() => null)))
      .toBe(USER);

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
    await expect(review.getByRole('heading')).toHaveText(
      'Let localhost:4173 read and send your private chats?'
    );
    const remember = review.getByRole('checkbox');
    await expect(remember).not.toBeChecked(); // the account works on several sites
    await remember.check();
    await Promise.all([
      review.waitForEvent('close'),
      review.getByRole('button', { name: 'Approve' }).click().catch(() => {}),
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

    // Setting up a device for Marmot chats, too (#257).
    const proof = await page.evaluate(() =>
      // biome-ignore lint/suspicious/noExplicitAny: window.nostr
      (window as any).nostr.signEvent({
        kind: 450,
        created_at: 1,
        tags: [['d', 'marmot.account-identity-proof.v2']],
        content: 'Authorize this MLS leaf key for my Marmot account',
      })
    );
    expect(proof).toMatchObject({ kind: 450, pubkey: USER });

    // Data the user encrypted to themselves still asks, with its warning (#63).
    const own = ask(USER, encrypt(userKey, USER, 'the key to another app'));
    const ownReviewOpened = page.waitForEvent('popup');
    await signer.getByRole('button', { name: /^Review this request/ }).click();
    const ownReview = await ownReviewOpened;
    await expect(ownReview.getByText("This can be the key to another app's private data")).toBeVisible();
    await Promise.all([
      ownReview.waitForEvent('close'),
      ownReview.getByRole('button', { name: 'Reject' }).click().catch(() => {}),
    ]);
    expect(await own).toMatch(/^error: /);
  });
});
