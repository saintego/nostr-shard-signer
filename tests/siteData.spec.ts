// A site's own encrypted data (#294): what a site encrypts to the user is marked
// in its NIP-44 nonce, so reading it back on the same site goes by Sync. Another
// site, or data the mark doesn't cover, still asks.
import { expect, test } from '@playwright/test';
import { nip44 } from 'nostr-tools';
import { generateSecretKey, getPublicKey } from 'nostr-tools/pure';
import { processRpc } from '../bunker/src/lib/crypto';
import { otherVerdict } from '../bunker/src/lib/groupRule';
import { levelTarget } from '../bunker/src/lib/groups';
import { isSiteData, isSiteDataDecrypt } from '../bunker/src/lib/siteData';

const sk = generateSecretKey();
const pk = getPublicKey(sk);
const A = 'https://notes.example';
const B = 'https://evil.example';

const encryptOn = (origin: string | undefined, to = pk) =>
  processRpc('nip44_encrypt', [to, 'secret'], sk, pk, origin);

test('text a site encrypts to the user is marked as that site’s, and still standard NIP-44', async () => {
  const c = await encryptOn(A);
  expect(await isSiteData(c, sk, A)).toBe(true);
  expect(await isSiteData(c, sk, B)).toBe(false);
  expect(await isSiteData(c, generateSecretKey(), A)).toBe(false); // another key can't check or make it
  expect(nip44.v2.decrypt(c, nip44.v2.utils.getConversationKey(sk, pk))).toBe('secret');
  // Each encryption gets a fresh nonce.
  expect(await encryptOn(A)).not.toBe(c);
});

test('reading it back on the same site goes by Sync; elsewhere it asks', async () => {
  const c = await encryptOn(A);
  const verdict = async (origin: string, params = [pk, c]) =>
    otherVerdict({
      method: 'nip44_decrypt',
      siteData: await isSiteDataDecrypt('nip44_decrypt', params, sk, pk, origin),
    });
  expect(await verdict(A)).toEqual({
    action: 'grant',
    target: { ...levelTarget('sync', 'create'), part: 'read' },
  });
  expect(await verdict(B)).toMatchObject({ action: 'ask', reason: 'private-data' });
  // Unmarked: encrypted before the mark, by another signer, or without a site.
  const plain = await encryptOn(undefined);
  expect(await verdict(A, [pk, plain])).toMatchObject({ action: 'ask', reason: 'private-data' });
});

test('only text to the user’s own key is marked or counted', async () => {
  const other = getPublicKey(generateSecretKey());
  const toOther = await encryptOn(A, other);
  expect(await isSiteData(toOther, sk, A)).toBe(false);
  const c = await encryptOn(A);
  expect(await isSiteDataDecrypt('nip44_decrypt', [other, c], sk, pk, A)).toBe(false);
  expect(await isSiteDataDecrypt('nip04_decrypt', [pk, c], sk, pk, A)).toBe(false);
  expect(await isSiteData('not base64!', sk, A)).toBe(false);
});
