// The registrar's sync (POST /sync, daily cron): every relay and KV get the
// newest event of every clientId. Runs the Worker in Node with faked relays.
import { expect, test } from '@playwright/test';
import {
  type Event as NostrEvent,
  finalizeEvent,
  generateSecretKey,
  matchFilter,
} from 'nostr-tools';
import worker from '../registrar/registrar-worker.js';

const rootKey = Uint8Array.from({ length: 32 }, () => 0xab);
const registration = (clientId: string, created_at: number, key = rootKey) =>
  finalizeEvent(
    { kind: 30078, created_at, tags: [['d', clientId]], content: '{"allowed_domains":[]}' },
    key
  );

interface Relay {
  events: NostrEvent[];
  /** Answers OK, but doesn't keep the event. */
  forgets?: boolean;
  rejects?: boolean;
  down?: boolean;
}
let relays: Record<string, Relay> = {};
const RealWebSocket = globalThis.WebSocket;

class FakeSocket extends EventTarget {
  private readonly relay: Relay;
  constructor(url: string) {
    super();
    this.relay = relays[url] as Relay;
    setTimeout(() => this.dispatchEvent(new Event(this.relay.down ? 'error' : 'open')), 0);
  }
  private answer(msg: unknown[]) {
    setTimeout(
      () => this.dispatchEvent(new MessageEvent('message', { data: JSON.stringify(msg) })),
      0
    );
  }
  send(raw: string) {
    const [type, first, filter] = JSON.parse(raw);
    if (type === 'REQ') {
      for (const e of this.relay.events)
        if (matchFilter(filter, e)) this.answer(['EVENT', first, e]);
      this.answer(['EOSE', first]);
      return;
    }
    if (this.relay.rejects) return this.answer(['OK', first.id, false, 'blocked']);
    if (!this.relay.forgets) this.relay.events.push(first);
    this.answer(['OK', first.id, true, '']);
  }
  close() {}
}

test.beforeEach(() => {
  globalThis.WebSocket = FakeSocket as unknown as typeof WebSocket;
});
test.afterEach(() => {
  globalThis.WebSocket = RealWebSocket;
});

test('the sync repairs relays and KV, and reports what stays missing', async () => {
  const old = registration('one', 100);
  const newest = registration('one', 200);
  const other = registration('two', 150);
  const forged = registration('one', 300, generateSecretKey());
  relays = {
    'wss://old.test': { events: [old, forged] },
    'wss://full.test': { events: [newest, other] },
    'wss://forgets.test': { events: [], forgets: true },
    'wss://rejects.test': { events: [other], rejects: true },
    'wss://down.test': { events: [], down: true },
  };
  const store = new Map([['event:one', JSON.stringify(old)]]);
  const env = {
    ROOT_PRIVATE_KEY_HEX: 'ab'.repeat(32),
    RELAY_URLS: Object.keys(relays).join(','),
    CHALLENGES_KV: {},
    REGISTRY_KV: {
      get: async (k: string) => store.get(k) ?? null,
      put: async (k: string, v: string) => void store.set(k, v),
      list: async () => ({
        keys: [...store.keys()].filter((k) => k.startsWith('event:')).map((name) => ({ name })),
        list_complete: true,
      }),
    },
  };
  const sync = () =>
    worker.fetch(new Request('https://registrar.test/sync', { method: 'POST' }), env, {});

  const report = await (await sync()).json();
  expect(report).toEqual({
    status: 'degraded',
    checkedAt: expect.any(String),
    registrations: 2,
    kvBackfilled: 2,
    relaysReachable: '4/5',
    relays: [
      { url: 'wss://old.test', reachable: true, missing: 2, repaired: 2 },
      { url: 'wss://full.test', reachable: true, missing: 0, repaired: 0 },
      { url: 'wss://forgets.test', reachable: true, missing: 2, repaired: 0, dropped: 2 },
      {
        url: 'wss://rejects.test',
        reachable: true,
        missing: 1,
        repaired: 0,
        rejected: ['blocked'],
      },
      { url: 'wss://down.test', reachable: false, error: 'WebSocket error' },
    ],
    underReplicated: [{ clientId: 'one', copies: 2 }],
  });
  expect(JSON.parse(store.get('event:one') ?? '').id).toBe(newest.id);
  expect(relays['wss://old.test']?.events.map((e) => e.id)).toContain(newest.id);
  expect((await sync()).status).toBe(429); // at most once per 5 minutes
});
