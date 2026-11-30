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
