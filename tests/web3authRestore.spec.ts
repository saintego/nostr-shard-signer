// Restoring a Web3Auth session on page load (#262): the first outcome ends the
// restore, and later logins' events don't reach it.
import { EventEmitter } from 'node:events';
import { expect, test } from '@playwright/test';
import type { Web3Auth } from '@web3auth/modal';
import { restoreWeb3AuthSession } from '../bunker/src/lib/web3authRestore.ts';

/** Web3Auth with a cached session that is still connecting. */
function connecting() {
  const w3a = Object.assign(new EventEmitter(), {
    connected: false,
    cachedConnector: 'auth',
    connection: null,
  });
  return w3a as unknown as Web3Auth & EventEmitter;
}

function outcomes() {
  const seen: string[] = [];
  return {
    seen,
    on: {
      connected: async () => void seen.push('connected'),
      noSession: async () => void seen.push('noSession'),
      failed: () => void seen.push('failed'),
      timedOut: () => void seen.push('timedOut'),
    },
  };
}

const EVENTS = ['connected', 'errored', 'rehydration_error'];
const listening = (w3a: EventEmitter) => EVENTS.map((e) => w3a.listenerCount(e));

test('a restored session leaves no listeners: a later failed login is not seen', async () => {
  const w3a = connecting();
  const { seen, on } = outcomes();
  await restoreWeb3AuthSession(w3a, on);
  expect(listening(w3a)).toEqual([1, 1, 1]);
  w3a.emit('connected');
  expect(listening(w3a)).toEqual([0, 0, 0]);
  // Log out, Sign in, close Google's window: Web3Auth emits 'errored'.
  w3a.emit('errored', new Error('popup closed'));
  expect(seen).toEqual(['connected']);
});

test('a failed restore ends it: a later connect is not taken for the restore', async () => {
  for (const event of ['errored', 'rehydration_error']) {
    const w3a = connecting();
    const { seen, on } = outcomes();
    await restoreWeb3AuthSession(w3a, on);
    w3a.emit(event);
    expect(listening(w3a)).toEqual([0, 0, 0]);
    w3a.emit('connected');
    expect(seen).toEqual(['failed']);
  }
});

test('no answer in 30 s ends the restore', async () => {
  const w3a = connecting();
  const { seen, on } = outcomes();
  const realSetTimeout = globalThis.setTimeout;
  let fire = () => {};
  globalThis.setTimeout = ((fn: () => void) => {
    fire = fn;
    return 0;
  }) as unknown as typeof setTimeout;
  try {
    await restoreWeb3AuthSession(w3a, on);
  } finally {
    globalThis.setTimeout = realSetTimeout;
  }
  fire();
  expect(listening(w3a)).toEqual([0, 0, 0]);
  w3a.emit('errored');
  expect(seen).toEqual(['timedOut']);
});
