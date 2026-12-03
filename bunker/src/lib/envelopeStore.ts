// A linked sign-in's own Evolu database (#73 D25, #98): copies of its
// envelope, under an owner derived from that login (or kept under the root,
// for unlinking). Opened in memory in the sign-in popup, like the global list.

import { createQueryBuilder, sqliteTrue } from '@evolu/common';
import {
  envelopeSchema,
  OFFLINE_TEST_STORES,
  openEnvelopeStore,
  stored,
  waitForSync,
} from './evoluStore';
import type { OpenListOptions } from './globalListModel';

export interface EnvelopeCopies {
  /** False when Evolu didn't sync: a copy may be missing. */
  readonly synced: boolean;
  readonly contents: () => Promise<string[]>;
  readonly write: (content: string) => Promise<void>;
  /** Waits up to `timeoutMs` for writes to sync (0: only read here), then closes. */
  readonly close: (timeoutMs?: number) => Promise<void>;
}

const query = createQueryBuilder(envelopeSchema);
const all = query((db) =>
  db.selectFrom('envelope').select(['id', 'content']).where('isDeleted', 'is not', sqliteTrue)
);
/**
 * How long opening waits for the relay's copy: past it, the relays' pointer
 * decides. As long as the global list's (globalList.ts): opening Evolu and
 * syncing took up to 5 s on a desktop, and with 2.5 s (#110) a new user's first
 * check failed (#227).
 */
const OPEN_SYNC_MS = 8000;
/** How long closing waits for writes to reach Evolu's relay. */
const CLOSE_SYNC_MS = 8000;

export async function openEnvelopeCopies(
  ownerSecret: Uint8Array,
  options: { sync?: boolean } & OpenListOptions = {}
): Promise<EnvelopeCopies> {
  const evolu = await openEnvelopeStore(ownerSecret, {
    memoryOnly: true,
    ...(options.sync === false ? { sync: false } : {}),
  });
  const sync = (ms: number) =>
    options.sync === false || OFFLINE_TEST_STORES
      ? Promise.resolve('NoRelays')
      : waitForSync(evolu.name, evolu.appOwner.id, ms);
  const syncing = sync(options.syncMs ?? OPEN_SYNC_MS);
  const result = options.enoughWith
    ? await Promise.race([syncing, options.enoughWith.then(() => 'Syncing')])
    : await syncing;
  // NoRelays: sync off on purpose (the test build, #127).
  const synced = result === 'Synced' || result === 'NoRelays';
  return {
    synced,
    contents: async () =>
      (await evolu.loadQuery(all))
        .map((r) => r.content)
        .filter((c): c is string => typeof c === 'string'),
    write: (content) => stored((options) => evolu.insert('envelope', { content }, options)),
    close: async (timeoutMs = CLOSE_SYNC_MS) => {
      if (timeoutMs > 0) await sync(timeoutMs);
      await evolu[Symbol.asyncDispose]();
    },
  };
}
