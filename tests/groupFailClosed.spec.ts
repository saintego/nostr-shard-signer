// Permission groups fail closed (#288): deletions by address, logins on the own
// site's first week, and a global grant that lacks the identity.
import { expect, test } from '@playwright/test';
import { accessVerdict, accountContext } from '../bunker/src/lib/grantsModel';
import { hostTarget, levelTarget } from '../bunker/src/lib/groups';
import { deletesOwn, type OwnDeletionFacts } from '../bunker/src/lib/ownDeletion';

const PK = 'a'.repeat(64);
const LIST = `30003:${PK}:bookmarks`;

const facts = (o: Partial<OwnDeletionFacts> = {}): OwnDeletionFacts => ({
  pubkey: PK,
  signedHere: new Set(['e1']),
  lastSignedAt: (address) => (address === LIST ? 'mine' : undefined),
  currentIdAt: async () => 'mine',
  ...o,
});
const deletion = (...tags: string[][]) => ({ kind: 5, created_at: 0, content: '', tags });

test('a deletion by address is own only while the site’s version is the current one', async () => {
  expect(await deletesOwn(deletion(['a', LIST]), facts())).toBe(true);
  expect(await deletesOwn(deletion(['e', 'e1'], ['a', LIST]), facts())).toBe(true);
  // Another app replaced the list since: deleting the address would remove its entries.
  const replaced = facts({ currentIdAt: async () => 'other app' });
  expect(await deletesOwn(deletion(['a', LIST]), replaced)).toBe(false);
  // The relays can't tell, or nothing is there: not proven own.
  expect(
    await deletesOwn(deletion(['a', LIST]), facts({ currentIdAt: async () => undefined }))
  ).toBe(false);
  expect(await deletesOwn(deletion(['a', LIST]), facts({ currentIdAt: async () => null }))).toBe(
    false
  );
  // An address this site never wrote, another author's, or an event it didn't sign.
  expect(await deletesOwn(deletion(['a', `30003:${PK}:other`]), facts())).toBe(false);
  expect(await deletesOwn(deletion(['a', `30003:${'b'.repeat(64)}:bookmarks`]), facts())).toBe(
    false
  );
  expect(await deletesOwn(deletion(['e', 'e2']), facts())).toBe(false);
  expect(await deletesOwn(deletion(), facts())).toBe(false);
});

test('the own site’s first week learns groups, but every login host asks', () => {
  const own = { kind: 'global' as const, own: true, ownSince: Date.now(), otherSites: [] };
  const now = Date.now();
  expect(accessVerdict(levelTarget('lists', 'create'), undefined, own, now, true).action).toBe(
    'learn'
  );
  for (const group of ['webLogin', 'relayLogin'] as const) {
    const verdict = accessVerdict(hostTarget(group, 'api.example.com'), undefined, own, now, true);
    expect(verdict).toEqual({ action: 'ask-group', popup: false, reconfirm: false });
  }
});

test('a global grant without the active identity asks: global, not own', () => {
  const grant = {
    identities: [
      { secretKey: '1'.repeat(64), pubkey: 'b'.repeat(64), label: null, own: true as const },
    ],
  };
  const now = Date.now();
  const missing = accountContext(grant, [], 'https://a.example', PK, now);
  expect(missing).toMatchObject({ kind: 'global', own: false });
  const chats = levelTarget('chats', 'create');
  expect(accessVerdict(chats, undefined, missing, now, true)).toMatchObject({
    action: 'ask-group',
    popup: true,
  });
  // A site-only login (no global grant) still signs: its owner holds the key.
  const siteOnly = accountContext(null, [], 'https://a.example', PK, now);
  expect(accessVerdict(chats, undefined, siteOnly, now, true)).toEqual({ action: 'sign' });
  // The identity in the grant: the own site.
  expect(accountContext(grant, [], 'https://a.example', 'b'.repeat(64), now)).toMatchObject({
    kind: 'global',
    own: true,
  });
});
