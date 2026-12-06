// Several groups in one question, in the signer (#285): a request for another
// group that arrives while a question is open joins it, also in the popup.
import * as nip44 from 'nostr-tools/nip44';
import { getEventHash, getPublicKey } from 'nostr-tools/pure';
import { expect, SHARED_SIGN_IN, test } from './fixtures.js';
import { signInShared } from './signInShared.ts';

const userKey = Buffer.from('11'.repeat(32), 'hex');
const USER = getPublicKey(userKey);
const friendKey = Buffer.from('22'.repeat(32), 'hex');
const FRIEND = getPublicKey(friendKey);

test.skip(!SHARED_SIGN_IN, 'needs shared sign-in in the build');

test('a login request joins the open chats question; unticked, it is denied', async ({
  context,
  page,
  pages,
}) => {
  const signer = await signInShared({ context, page, pages }, userKey);
  const event = { kind: 14, created_at: 1, tags: [['p', USER]], content: 'hi', pubkey: FRIEND };
  const text = JSON.stringify({ ...event, id: getEventHash(event) });
  const cipher = nip44.encrypt(text, nip44.getConversationKey(friendKey, USER));
  const decrypted = page.evaluate(
    ([p, c]) =>
      // biome-ignore lint/suspicious/noExplicitAny: window.nostr
      (window as any).nostr.nip44.decrypt(p, c).catch((e: Error) => `error: ${e.message}`),
    [FRIEND, cipher]
  );
  const opened = page.waitForEvent('popup');
  await signer.getByRole('button', { name: /^Review this request/ }).click();
  const review = await opened;
  await expect(review.getByRole('heading')).toContainText('private chats');

  // While it's open, the page asks for a login to another service (NIP-98).
  const login = page.evaluate(() =>
    // biome-ignore lint/suspicious/noExplicitAny: window.nostr
    (window as any).nostr
      .signEvent({
        kind: 27235,
        created_at: Math.floor(Date.now() / 1000),
        tags: [
          ['u', 'https://api.example.com/upload'],
          ['method', 'POST'],
        ],
        content: '',
      })
      .then(() => 'signed')
      .catch((e: Error) => `error: ${e.message}`)
  );
  await expect(review.getByRole('heading')).toHaveText('localhost:4173 asks for:');
  const chats = review.getByRole('checkbox', { name: 'Private chats (NIP-17)' });
  const api = review.getByRole('checkbox', { name: 'Log in to api.example.com' });
  await expect(chats).toBeChecked();
  await expect(api).toBeChecked();
  await api.uncheck();
  await Promise.all([
    review.waitForEvent('close'),
    review
      .getByRole('button', { name: 'Allow selected' })
      .click()
      .catch(() => {}),
  ]);
  expect(await decrypted).toBe(text);
  expect(await login).toBe('error: Refused: not allowed on this site');
});

// Declared permissions (#286): the app's groups join the first group question.
test('declared groups are asked with the first question, once', async ({
  context,
  page,
  pages,
}) => {
  const signer = await signInShared({ context, page, pages }, userKey, {
    permissions: ['marmot', 'sync_everything', 'sign_event:13', 'nip44_decrypt', 'sync'],
  });
  const event = { kind: 14, created_at: 1, tags: [['p', USER]], content: 'hi', pubkey: FRIEND };
  const text = JSON.stringify({ ...event, id: getEventHash(event) });
  const cipher = nip44.encrypt(text, nip44.getConversationKey(friendKey, USER));
  const decrypted = page.evaluate(
    ([p, c]) =>
      // biome-ignore lint/suspicious/noExplicitAny: window.nostr
      (window as any).nostr.nip44.decrypt(p, c).catch((e: Error) => `error: ${e.message}`),
    [FRIEND, cipher]
  );
  const opened = page.waitForEvent('popup');
  await signer.getByRole('button', { name: /^Review this request/ }).click();
  const review = await opened;
  // Chats (the request; sign_event:13 and nip44_decrypt are chats too), Marmot
  // and sync, once each; the unknown entry is ignored.
  await expect(review.getByRole('heading')).toHaveText('localhost:4173 asks for:');
  await expect(review.getByRole('checkbox')).toHaveCount(3);
  await review.getByRole('checkbox', { name: /^Syncing/ }).uncheck();
  await Promise.all([
    review.waitForEvent('close'),
    review
      .getByRole('button', { name: 'Allow selected' })
      .click()
      .catch(() => {}),
  ]);
  expect(await decrypted).toBe(text);

  // Marmot was allowed with it: a key package is signed without a question.
  const signed = await page.evaluate(() =>
    // biome-ignore lint/suspicious/noExplicitAny: window.nostr
    (window as any).nostr
      .signEvent({ kind: 443, created_at: Math.floor(Date.now() / 1000), tags: [], content: 'kp' })
      .then((e: { kind: number }) => e.kind)
      .catch((e: Error) => `error: ${e.message}`)
  );
  expect(signed).toBe(443);
});
