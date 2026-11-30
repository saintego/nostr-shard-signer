// "Publish again" (#157): read every relay first, skip what's newer anywhere,
// profiles, follows and relay lists only when ticked, each to its own relays.
import { expect, test } from '@playwright/test';
import type { Event, Filter } from 'nostr-tools';
import { finalizeEvent, generateSecretKey } from 'nostr-tools/pure';
import { LIST_D } from '../bunker/src/lib/listCopy';
import {
  checkItems,
  republishItems,
  tickedByDefault,
  writeRelaysOf,
} from '../bunker/src/lib/republish';

const identity = generateSecretKey();
const counterKey = generateSecretKey();
const ev = (sk: Uint8Array, kind: number, created_at: number, tags: string[][] = []) =>
  finalizeEvent({ kind, created_at, tags, content: '' }, sk);
const SIGNER = ['wss://signer-a', 'wss://signer-b'];

const relayList = ev(identity, 10002, 100, [
  ['r', 'wss://mine.example'],
  ['r', 'wss://write.example', 'write'],
  ['r', 'wss://read.example', 'read'],
]);
const follows = ev(identity, 3, 100);
const vault = ev(identity, 30078, 100, [['d', 'evolustr:signer:abc']]);
const counter = ev(counterKey, 30078, 100, [['d', 'nostr-shard-signer/counter']]);
const copy = ev(counterKey, 30078, 100, [['d', LIST_D]]);
const pointer = ev(generateSecretKey(), 30078, 100, [['d', 'p']]);

test("each event goes to the signer's relays, an identity's also to its own write relays", () => {
  expect(writeRelaysOf([relayList]).get(relayList.pubkey)).toEqual([
    'wss://mine.example',
    'wss://write.example',
  ]);
  const items = republishItems(
    { events: [relayList, follows, vault, counter, copy], pointers: [pointer] },
    SIGNER
  );
  const by = Object.fromEntries(items.map((i) => [i.kind, i.relays]));
  expect(by.follows).toEqual([...SIGNER, 'wss://mine.example', 'wss://write.example']);
  expect(by.vault).toEqual(by.follows);
  expect(by.counter).toEqual(SIGNER);
  expect(by.list).toEqual(SIGNER);
  expect(by.pointer).toEqual(SIGNER);
  // A forged event is left out.
  const forged = { ...ev(identity, 0, 100), sig: '00'.repeat(64) };
  expect(republishItems({ events: [forged], pointers: [] }, SIGNER)).toEqual([]);
});

test("a follow list older than one on a relay isn't sent; with none newer, only when ticked", async () => {
  const items = republishItems({ events: [follows, vault], pointers: [] }, SIGNER);
  const newerFollows = ev(identity, 3, 200);
  // Only the user's own relay holds the newer follow list.
  const query = async (f: Filter, relays: readonly string[]): Promise<Event[] | null> =>
    f.kinds?.includes(3) && relays.includes('wss://mine.example') ? [newerFollows] : [];
  const withOwn = republishItems({ events: [follows, vault, relayList], pointers: [] }, SIGNER);
  const states = await checkItems(withOwn, query);
  const of = (kind: string) => states[withOwn.findIndex((i) => i.kind === kind)];
  expect(of('follows')).toBe('newer');
  expect(tickedByDefault('follows', 'newer', true)).toBe(false);
  // No newer version anywhere: still not sent unless ticked; vaults are.
  const quiet = await checkItems(items, async () => []);
  expect(quiet).toEqual(['none', 'none']);
  expect(tickedByDefault('follows', 'none', true)).toBe(false);
  expect(tickedByDefault('vault', 'none', true)).toBe(true);
  // Couldn't check: nothing is ticked.
  expect(await checkItems(items, async () => null)).toEqual(['unknown', 'unknown']);
  expect(tickedByDefault('vault', 'unknown', true)).toBe(false);
});

test('old link pointers only when ticked (#146)', () => {
  expect(tickedByDefault('pointer', 'none', true)).toBe(true);
  expect(tickedByDefault('pointer', 'none', false)).toBe(false);
});
