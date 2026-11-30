// "Nothing there" waits for every relay (#153): the fastest relays often lack
// what a slower one holds (an app's data, a list on the user's own relays).
// queryRelays reads this way for the trust rule, lookUp and the account checks.
import { expect, test } from '@playwright/test';
import type { Event } from 'nostr-tools';
import { queryEach } from '../bunker/src/lib/relayPublish';

const event = { id: 'e1' } as Event;
const URLS = ['wss://a', 'wss://b', 'wss://c', 'wss://slow'];

/** Each relay answers after `ms`, with the event or empty. */
const relays =
  (spec: Record<string, { ms: number; has: boolean }>) =>
  (relay: string): Promise<Event[]> =>
    new Promise((r) => setTimeout(() => r(spec[relay]?.has ? [event] : []), spec[relay]?.ms ?? 0));

test('three fast relays answer empty and a slow one has it: found, not "nothing there"', async () => {
  const answerOf = relays({
    'wss://a': { ms: 5, has: false },
    'wss://b': { ms: 10, has: false },
    'wss://c': { ms: 15, has: false },
    'wss://slow': { ms: 400, has: true },
  });
  expect(await queryEach(URLS, answerOf)).toEqual([event]);
});

test('found on a fast relay: no wait for the slow one', async () => {
  const answerOf = relays({
    'wss://a': { ms: 5, has: true },
    'wss://b': { ms: 10, has: false },
    'wss://c': { ms: 15, has: false },
    'wss://slow': { ms: 3000, has: false },
  });
  const start = Date.now();
  expect(await queryEach(URLS, answerOf)).toEqual([event]);
  expect(Date.now() - start).toBeLessThan(1500);
});

test('nothing on any relay: "nothing there" once every relay answered', async () => {
  const answerOf = relays(
    Object.fromEntries(URLS.map((u, i) => [u, { ms: 5 + i * 100, has: false }]))
  );
  const start = Date.now();
  expect(await queryEach(URLS, answerOf)).toEqual([]);
  expect(Date.now() - start).toBeGreaterThanOrEqual(300); // it waited for the slowest
});

test("#176: with all, a fast relay's older version doesn't stop the read; the slow newer one is there", async () => {
  const v1 = { id: 'v1', created_at: 1 } as Event;
  const v2 = { id: 'v2', created_at: 2 } as Event;
  const answerOf = (relay: string): Promise<Event[]> =>
    new Promise((r) =>
      setTimeout(() => r(relay === 'wss://slow' ? [v2] : [v1]), relay === 'wss://slow' ? 300 : 5)
    );
  // Without all, the quorum stops at the old version.
  expect((await queryEach(URLS, answerOf))?.map((e) => e.id)).toEqual(['v1']);
  // With all (the trust rule, markers, relisting), the newer one is in the answer.
  expect((await queryEach(URLS, answerOf, { all: true }))?.map((e) => e.id).sort()).toEqual([
    'v1',
    'v2',
  ]);
});
