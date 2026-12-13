// Unit tests for multi-login account switching (#307): multi-account cache
// book parsing, unified account list building, and WNJ_SESSION acceptance rules.
import { expect, test } from '@playwright/test';
import { buildAccountList } from '../bunker/src/lib/accountList.ts';
import {
  activeAccountCache,
  MAX_SITE_ACCOUNTS,
  parseSiteCacheBook,
  type SiteCache,
} from '../bunker/src/lib/siteCache.ts';
import { acceptedWnjPubkey } from '../bunker/src/lib/wnjSession.ts';

const pk = (ch: string) => ch.repeat(64);

const makeCache = (
  storeKey: string,
  pubkeys: string[],
  label: string | null = null
): SiteCache => ({
  storeKey,
  identities: pubkeys.map((pubkey, i) => ({
    secretKey: pk(String((i + 1) % 10)),
    pubkey,
    label,
  })),
  active: pubkeys[0] as string,
  createdAt: Date.now(),
});

test('parseSiteCacheBook promotes legacy single SiteCache to a 1-account book', () => {
  const legacy = makeCache(pk('a'), [pk('1')]);
  const book = parseSiteCacheBook(legacy);
  expect(book).not.toBeNull();
  if (!book) return;
  expect(book.version).toBe(2);
  expect(book.activeStoreKey).toBe(pk('a'));
  expect(book.accounts).toHaveLength(1);
  expect(activeAccountCache(book)).toEqual(legacy);
});

test('parseSiteCacheBook validates multi-account book and rejects duplicate storeKeys or overflow', () => {
  const a = makeCache(pk('a'), [pk('1')], 'Personal');
  const b = makeCache(pk('b'), [pk('2')], 'Work');
  const book = parseSiteCacheBook({ version: 2, activeStoreKey: pk('b'), accounts: [a, b] });
  expect(book).not.toBeNull();
  if (!book) return;
  expect(book.accounts).toHaveLength(2);
  expect(activeAccountCache(book).storeKey).toBe(pk('b'));

  // Duplicate storeKey is rejected.
  expect(parseSiteCacheBook({ version: 2, activeStoreKey: pk('a'), accounts: [a, a] })).toBeNull();

  // More than MAX_SITE_ACCOUNTS is rejected.
  const tooMany = Array.from({ length: MAX_SITE_ACCOUNTS + 1 }, (_, i) =>
    makeCache(i.toString(16).padStart(64, '0'), [pk('1')])
  );
  expect(
    parseSiteCacheBook({ version: 2, activeStoreKey: tooMany[0]?.storeKey, accounts: tooMany })
  ).toBeNull();
});

test('buildAccountList combines multiple global accounts and an external signer', () => {
  const a = makeCache(pk('a'), [pk('1'), pk('2')], 'Personal');
  const b = makeCache(pk('b'), [pk('3')], 'Work');
  const result = buildAccountList({
    accounts: [a, b],
    activeStoreKey: pk('b'),
    activePubkey: pk('3'),
    wnjPubkey: pk('f'),
    wnjActive: false,
  });
  expect(result.loginCount).toBe(3);
  expect(result.items).toHaveLength(4);
  expect(result.activeId).toBe(`${pk('b')}:${pk('3')}`);
  expect(result.items.at(-1)).toMatchObject({
    id: `wnj:${pk('f')}`,
    pubkey: pk('f'),
    source: 'external',
  });

  const externalActive = buildAccountList({
    accounts: [a],
    activeStoreKey: pk('a'),
    activePubkey: pk('1'),
    wnjPubkey: pk('f'),
    wnjActive: true,
  });
  expect(externalActive.activeId).toBe(`wnj:${pk('f')}`);
  expect(externalActive.loginCount).toBe(2);
});

test('acceptedWnjPubkey blocks unsolicited WNJ_SESSION while holding a key (#67, #307)', () => {
  const wnj = pk('c');
  // Unsolicited while signer holds a key: refused.
  expect(acceptedWnjPubkey({ pubkey: wnj }, true, false)).toBeNull();
  // Background notice while signer holds a key: accepted without activating.
  expect(acceptedWnjPubkey({ pubkey: wnj, active: false }, true, false)).toEqual({
    pubkey: wnj,
    activate: false,
  });
  // Explicit user request while signer holds a key: accepted and activated.
  expect(acceptedWnjPubkey({ pubkey: wnj }, true, true)).toEqual({
    pubkey: wnj,
    activate: true,
  });
  // No key held: accepted and activated.
  expect(acceptedWnjPubkey({ pubkey: wnj }, false, false)).toEqual({
    pubkey: wnj,
    activate: true,
  });
  // Malformed pubkey: always refused.
  expect(acceptedWnjPubkey({ pubkey: 'not-a-pubkey' }, false, true)).toBeNull();
});
