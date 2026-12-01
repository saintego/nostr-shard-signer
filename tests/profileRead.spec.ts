// The profile is read where the identity keeps it (#170): the default relays
// plus its own NIP-65 write relays; the newest version wins (#198).
import { expect, test } from '@playwright/test';
import { profileRelays, readProfile, writeRelays } from '../bunker/src/lib/profileRead.ts';

type Ev = { created_at: number; content: string; tags: string[][]; kind: number };
const profile = (created_at: number, p: object): Ev => ({
  kind: 0,
  created_at,
  content: JSON.stringify(p),
  tags: [],
});
const relayList = (created_at: number, tags: string[][]): Ev => ({
  kind: 10002,
  created_at,
  content: '',
  tags,
});

/** Relays holding events; the query answers with what the asked relays hold. */
const world = (held: Record<string, Ev[]>) => {
  const asked: string[][] = [];
  const query = async (relays: readonly string[], filter: { kinds?: number[] }) => {
    asked.push([...relays]);
    return relays.flatMap((r) => (held[r] ?? []).filter((e) => filter.kinds?.includes(e.kind)));
  };
  return { query, asked };
};

const DEFAULTS = ['wss://relay.damus.io', 'wss://nos.lol', 'wss://relay.primal.net'];

test('a profile only on the identity own relay is found', async () => {
  const { query } = world({
    'wss://nos.lol': [
      relayList(10, [
        ['r', 'wss://own.example'],
        ['r', 'wss://in.example', 'read'],
      ]),
    ],
    'wss://own.example': [profile(50, { name: 'Trip', picture: 'https://x.example/a.png' })],
    'wss://in.example': [profile(99, { name: 'read-only relay, not asked' })],
  });
  expect(await readProfile('pk', DEFAULTS, query)).toEqual({
    name: 'Trip',
    picture: 'https://x.example/a.png',
  });
});

test('the newest version wins across default and own relays', async () => {
  const { query } = world({
    'wss://relay.damus.io': [profile(10, { name: 'Old' })],
    'wss://nostr.mom': [relayList(5, [['r', 'wss://own.example']])],
    'wss://own.example': [profile(20, { name: 'New', about: 'Hi' })],
  });
  expect(await readProfile('pk', DEFAULTS, query)).toEqual({ name: 'New', about: 'Hi' });
});

test('without a relay list only the defaults are asked; nothing found gives null', async () => {
  const { query, asked } = world({});
  expect(await readProfile('pk', DEFAULTS, query)).toBeNull();
  expect(asked).toHaveLength(2); // the profile and the relay list, at once
});

test('write relays: newest list, wss only, no duplicates, at most 10', () => {
  const many = Array.from({ length: 12 }, (_, i) => ['r', `wss://r${i}.example`]);
  expect(
    writeRelays([relayList(1, [['r', 'wss://old.example']]), relayList(2, many)])
  ).toHaveLength(10);
  expect(
    writeRelays([
      relayList(3, [
        ['r', 'wss://a.example'],
        ['r', 'wss://a.example', 'write'],
        ['r', 'ws://plain.example'],
        ['r', 'https://web.example'],
        ['r', 'wss://b.example', 'read'],
      ]),
    ])
  ).toEqual(['wss://a.example']);
  expect(writeRelays([])).toEqual([]);
});

test('profile edits go to the defaults and the identity own write relays (#170)', async () => {
  const { query } = world({
    'wss://nostr.mom': [
      relayList(5, [
        ['r', 'wss://own.example'],
        ['r', 'wss://nos.lol'],
        ['r', 'wss://in.example', 'read'],
      ]),
    ],
  });
  expect(await profileRelays('pk', DEFAULTS, query)).toEqual([...DEFAULTS, 'wss://own.example']);
  // Without a relay list, the defaults only.
  expect(await profileRelays('pk', DEFAULTS, world({}).query)).toEqual(DEFAULTS);
});
