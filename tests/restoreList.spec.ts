// /restore puts a backup's list back into the account (#137, option c).
import { expect, test } from '@playwright/test';
import type { GlobalList, ListedIdentity } from '../bunker/src/lib/globalListModel.ts';
import { applyPutBack, isEmptyPlan, putBackPlan } from '../bunker/src/lib/restoreList.ts';

const id = (o: Partial<ListedIdentity> & { pubkey: string }): ListedIdentity => ({
  index: null,
  storedKey: null,
  label: null,
  createdOn: null,
  usedElsewhere: false,
  sites: [],
  ...o,
});

const derived = id({ pubkey: 'a', index: 0, label: 'Main', sites: ['https://one.example'] });
const stored = id({
  pubkey: 'b',
  storedKey: 'cd'.repeat(32),
  createdOn: 'https://worldtrip.example',
  sites: ['https://minimal.example'],
});

test('after a wipe: every identity and pairing of the backup is missing', () => {
  const plan = putBackPlan([derived, stored], []);
  expect(plan.identities.map((i) => i.pubkey)).toEqual(['a', 'b']);
  expect(plan.pairings).toEqual([
    { pubkey: 'a', origin: 'https://one.example' },
    { pubkey: 'b', origin: 'https://minimal.example' },
  ]);
});

test('only what the live list lacks: nothing removed, renamed or doubled', () => {
  const live = [{ ...derived, label: 'Renamed since', sites: ['https://one.example'] }];
  const plan = putBackPlan([derived, stored], live);
  expect(plan.identities.map((i) => i.pubkey)).toEqual(['b']);
  expect(plan.pairings).toEqual([{ pubkey: 'b', origin: 'https://minimal.example' }]);
  expect(isEmptyPlan(putBackPlan([derived], live))).toBe(true);
  // An entry with neither an index nor a key can't be put back.
  expect(putBackPlan([id({ pubkey: 'c' })], []).identities).toEqual([]);
});

test('writing: stored identities with their key, derived by index, then the pairings', async () => {
  const calls: unknown[][] = [];
  const list = {
    addStored: async (...a: unknown[]) => void calls.push(['stored', ...a]),
    addDerived: async (...a: unknown[]) => void calls.push(['derived', ...a]),
    pair: async (...a: unknown[]) => void calls.push(['pair', ...a]),
    markUsedElsewhere: async (...a: unknown[]) => void calls.push(['mark', ...a]),
  } as unknown as GlobalList;
  await applyPutBack(list, putBackPlan([derived, stored], []));
  expect(calls).toEqual([
    ['derived', 0, 'a', null, 'Main'],
    ['stored', 'cd'.repeat(32), 'b', 'https://worldtrip.example', null],
    ['pair', 'a', 'https://one.example'],
    ['pair', 'b', 'https://minimal.example'],
  ]);
});

// #273: a site unpaired after the backup stays unpaired.
test('a site unpaired since the backup is not paired again', () => {
  const twoSites = { ...derived, sites: ['https://one.example', 'https://two.example'] };
  const live = [{ ...derived, sites: ['https://two.example'] }];
  const unpaired = [{ pubkey: 'a', origin: 'https://one.example' }];
  expect(isEmptyPlan(putBackPlan([twoSites], live, unpaired))).toBe(true);
  // After a wipe there are no deleted rows: everything comes back.
  expect(putBackPlan([twoSites], []).pairings).toHaveLength(2);
});

// #273: "used elsewhere" (D13) comes back with a derived identity.
test('an exported derived identity keeps "used elsewhere"', async () => {
  const exported = { ...derived, usedElsewhere: true };
  const calls: unknown[][] = [];
  const list = {
    addDerived: async (...a: unknown[]) => void calls.push(['derived', ...a]),
    pair: async () => {},
    markUsedElsewhere: async (...a: unknown[]) => void calls.push(['mark', ...a]),
  } as unknown as GlobalList;
  await applyPutBack(list, putBackPlan([exported], []));
  expect(calls).toEqual([
    ['derived', 0, 'a', null, 'Main'],
    ['mark', 'a', 0],
  ]);
  // A live identity that lost the mark gets it back; one that has it doesn't change.
  expect(putBackPlan([exported], [derived]).marks).toEqual([{ pubkey: 'a', index: 0 }]);
  expect(isEmptyPlan(putBackPlan([exported], [exported]))).toBe(true);
  // Stored identities are marked by addStored itself.
  expect(putBackPlan([{ ...stored, usedElsewhere: true }], []).marks).toEqual([]);
});
