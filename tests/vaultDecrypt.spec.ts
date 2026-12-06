// The Sync decrypt (#287, evolustr #79): silent only when the decrypted wrap is
// a v2 secret for the caller's own app, checked in the signer before the page
// gets the text. Any other ciphertext in the site's vault asks.
import { expect, test } from '@playwright/test';
import { nip44 } from 'nostr-tools';
import { generateSecretKey, getPublicKey } from 'nostr-tools/pure';
import { otherVerdict } from '../bunker/src/lib/groupRule';
import { isOwnVaultDecrypt, type VaultDecryptDeps } from '../bunker/src/lib/vaultDecrypt';

const sk = generateSecretKey();
const pk = getPublicKey(sk);
const ORIGIN = 'https://notes.example';
const S = 'ab'.repeat(32);

const wrap = (plaintext: string) =>
  nip44.v2.encrypt(plaintext, nip44.v2.utils.getConversationKey(sk, pk));
const v2 = (appId: string) => JSON.stringify({ v: 2, appId, s: S });

/** An Evolustr signer whose vault holds `ciphertext`, for the app `notes`. */
const fakeEvolustr = (ciphertext: string, seen: string[]): VaultDecryptDeps['evolustr'] => ({
  isOwnVaultCiphertext: async (_caller: unknown, c: string) => c === ciphertext,
  checkVaultSecret: async (caller: { origin: string }, plaintext: string) => {
    seen.push(plaintext);
    return caller.origin === ORIGIN && plaintext === v2('notes');
  },
});

const deps = (evolustr: VaultDecryptDeps['evolustr']): VaultDecryptDeps => ({
  pubkey: pk,
  secretKey: sk,
  caller: { identity: 'verified', origin: ORIGIN },
  evolustr,
});

/** The verdict decideGroups gives a decrypt that isn't a chat. */
const decide = async (params: string[], d: VaultDecryptDeps) => ({
  verdict: otherVerdict({
    method: 'nip44_decrypt',
    chatDecrypt: false,
    ownVaultDecrypt: await isOwnVaultDecrypt('nip44_decrypt', params, d),
  }),
});

test('a v2 wrap of the caller’s own app goes by Sync', async () => {
  const c = wrap(v2('notes'));
  const seen: string[] = [];
  const { verdict } = await decide([pk, c], deps(fakeEvolustr(c, seen)));
  expect(verdict).toMatchObject({ action: 'grant', target: { group: 'sync' } });
  // The check ran on the plaintext, decrypted in the signer.
  expect(seen).toEqual([v2('notes')]);
});

test('another app’s ciphertext in the site’s vault asks, v1 or v2', async () => {
  const v1 = Buffer.from(S, 'hex').toString('base64url');
  for (const plaintext of [v2('other-app'), v1]) {
    const c = wrap(plaintext);
    const { verdict } = await decide([pk, c], deps(fakeEvolustr(c, [])));
    expect(verdict).toEqual({ action: 'ask', reason: 'private-data', popup: true });
  }
  // Not in the vault at all: asks without decrypting for the check.
  const seen: string[] = [];
  const c = wrap(v2('notes'));
  const { verdict } = await decide([pk, c], deps(fakeEvolustr('x', seen)));
  expect(verdict).toMatchObject({ action: 'ask', reason: 'private-data' });
  expect(seen).toEqual([]);
});
