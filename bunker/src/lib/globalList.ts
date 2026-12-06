// The global list (#73 D8, D9, D11; #84): the user's identities, where each
// was created and which sites it's paired with. Readable only with the root,
// so only in the global sign-in popup. The popup opens it in memory (nothing
// kept on the signer's own origin, D23), waits for Evolu to sync, reads it,
// writes the user's choice and waits for that to sync before closing.
//
// The model (pure) is in globalListModel.ts.

import {
  createQueryBuilder,
  DateIso,
  NonEmptyTrimmedString100,
  NonNegativeInt,
  sqliteTrue,
} from '@evolu/common';
import { canonicalOrigin, deriveGlobalStoreKey } from './derive';
import {
  globalSchema,
  OFFLINE_TEST_STORES,
  openGlobalStore,
  stored,
  waitForSync,
} from './evoluStore';
import {
  buildList,
  type GlobalList,
  linkFromRow,
  newestLinks,
  type OpenListOptions,
  type SyncResult,
} from './globalListModel';

// ── Evolu ─────────────────────────────────────────────────────────────────────

const query = createQueryBuilder(globalSchema);
const identitiesQuery = query((db) =>
  db
    .selectFrom('identity')
    // storedKey too (#193): without it a stored identity (brought over, D9)
    // can't be granted to a site, and backups leave its key out.
    .select(['id', 'pubkey', 'derivationIndex', 'storedKey', 'label', 'createdOn', 'usedElsewhere'])
    .where('isDeleted', 'is not', sqliteTrue)
);
const pairingsQuery = query((db) =>
  db
    .selectFrom('pairedSite')
    .select(['id', 'origin', 'identityPubkey'])
    .where('isDeleted', 'is not', sqliteTrue)
);
// Unpaired sites (#273): rows deleted by `unpair`.
const unpairedQuery = query((db) =>
  db
    .selectFrom('pairedSite')
    .select(['id', 'origin', 'identityPubkey'])
    .where('isDeleted', 'is', sqliteTrue)
);

const linksQuery = query((db) =>
  db
    .selectFrom('link')
    .select([
      'id',
      'provider',
      'masked',
      'scope',
      'pointerPubkey',
      'pointerKey',
      'pointerD',
      'envelopeOwner',
      'version',
      'pointerEvent',
      'linkedAt',
      'unlinkedAt',
    ])
    .where('isDeleted', 'is not', sqliteTrue)
);

/**
 * How long opening waits for the list to sync. The list lives in memory only,
 * so a returning user's identities, names and paired sites all come from this
 * sync: 2.5 s (#110) left them out on a phone (#125). Past it the window goes
 * on with the device and the relays (`synced` says so).
 */
const OPEN_SYNC_MS = 8000;
/** How long closing waits for writes to reach Evolu's relay. */
const CLOSE_SYNC_MS = 8000;

/** Opens the global list for `root`, in memory, and waits for its first sync. */
export async function openGlobalList(
  root: Uint8Array,
  options: { sync?: boolean } & OpenListOptions = {}
): Promise<GlobalList> {
  const ownerSecret = await deriveGlobalStoreKey(root);
  const evolu = await openGlobalStore(ownerSecret, {
    memoryOnly: true,
    ...(options.sync === false ? { sync: false } : {}),
  });
  ownerSecret.fill(0);
  const sync = (ms: number) =>
    options.sync === false || OFFLINE_TEST_STORES
      ? Promise.resolve<SyncResult>('NoRelays')
      : waitForSync(evolu.name, evolu.appOwner.id, ms);
  const openMs = options.syncMs ?? OPEN_SYNC_MS;
  const synced = options.enoughWith
    ? await Promise.race([sync(openMs), options.enoughWith.then((): SyncResult => 'Syncing')])
    : await sync(openMs);

  const load = async () => {
    const [ids, pairs] = await Promise.all([
      evolu.loadQuery(identitiesQuery),
      evolu.loadQuery(pairingsQuery),
    ]);
    return buildList(ids, pairs);
  };

  return {
    synced,
    load,
    unpaired: async () =>
      (await evolu.loadQuery(unpairedQuery)).flatMap((p) =>
        p.origin && p.identityPubkey ? [{ pubkey: p.identityPubkey, origin: p.origin }] : []
      ),
    addDerived: (index, pubkey, createdOn, label) =>
      stored((options) =>
        evolu.insert(
          'identity',
          {
            derivationIndex: NonNegativeInt.orThrow(index),
            storedKey: null,
            pubkey: NonEmptyTrimmedString100.orThrow(pubkey),
            label,
            createdOn: createdOn === null ? null : canonicalOrigin(createdOn),
            usedElsewhere: null,
          },
          options
        )
      ),
    addStored: (secretKeyHex, pubkey, createdOn, label) =>
      stored((options) =>
        evolu.insert(
          'identity',
          {
            derivationIndex: null,
            storedKey: secretKeyHex,
            pubkey: NonEmptyTrimmedString100.orThrow(pubkey),
            label,
            createdOn: createdOn === null ? null : canonicalOrigin(createdOn),
            usedElsewhere: DateIso.orThrow(new Date().toISOString()),
          },
          options
        )
      ),
    pair: async (pubkey, origin) => {
      const o = canonicalOrigin(origin);
      const pairs = await evolu.loadQuery(pairingsQuery);
      if (pairs.some((p) => p.origin === o && p.identityPubkey === pubkey)) return;
      await stored((options) =>
        evolu.insert(
          'pairedSite',
          {
            origin: NonEmptyTrimmedString100.orThrow(o),
            identityPubkey: NonEmptyTrimmedString100.orThrow(pubkey),
          },
          options
        )
      );
    },
    unpair: async (pubkey, origin) => {
      const o = canonicalOrigin(origin);
      const pairs = (await evolu.loadQuery(pairingsQuery)).filter(
        (p) => p.origin === o && p.identityPubkey === pubkey
      );
      for (const p of pairs)
        await stored((options) =>
          evolu.update('pairedSite', { id: p.id, isDeleted: sqliteTrue }, options)
        );
    },
    links: async () => newestLinks((await evolu.loadQuery(linksQuery)).map(linkFromRow)),
    saveLink: (link) =>
      stored((options) =>
        evolu.insert(
          'link',
          {
            provider: NonEmptyTrimmedString100.orThrow(link.provider),
            masked: link.masked,
            scope: link.scope === 'full' ? 'full' : JSON.stringify(link.scope),
            pointerPubkey: NonEmptyTrimmedString100.orThrow(link.pointerPubkey),
            pointerKey: link.pointerKey,
            pointerD: link.pointerD,
            envelopeOwner: link.envelopeOwner,
            version: NonNegativeInt.orThrow(link.version),
            pointerEvent: link.pointerEvent,
            linkedAt: DateIso.orThrow(link.linkedAt),
            unlinkedAt: link.unlinkedAt ? DateIso.orThrow(link.unlinkedAt) : null,
          },
          options
        )
      ),
    markUsedElsewhere: async (pubkey, index) => {
      const usedElsewhere = DateIso.orThrow(new Date().toISOString());
      const rows = (await evolu.loadQuery(identitiesQuery)).filter((r) => r.pubkey === pubkey);
      if (rows.length === 0 && index !== null) {
        await stored((options) =>
          evolu.insert(
            'identity',
            {
              derivationIndex: NonNegativeInt.orThrow(index),
              storedKey: null,
              pubkey: NonEmptyTrimmedString100.orThrow(pubkey),
              label: null,
              createdOn: null,
              usedElsewhere,
            },
            options
          )
        );
      }
      for (const r of rows)
        await stored((options) => evolu.update('identity', { id: r.id, usedElsewhere }, options));
    },
    close: async (timeoutMs = CLOSE_SYNC_MS) => {
      const result: SyncResult = timeoutMs > 0 ? await sync(timeoutMs) : 'Syncing';
      await evolu[Symbol.asyncDispose]();
      return result;
    },
  };
}
