// The grants store (#272): what each site may do (grantsModel.ts), which sites
// use which identity, the trust rule's records and the Activity log, for the
// whole account. With the global account it's one Evolu owner,
// HKDF(root, grants), that every site's grant carries: each site's widget reads
// every row and writes its own site's. Without it (a site-only account, or a
// cache made before #272) the rows stay in this site's storage on this device.
//
// Readers get a snapshot kept in memory, so a request's decision doesn't wait
// for the database.

import {
  createIdFromString,
  createQueryBuilder,
  DateIso,
  String as EvoluString,
  NonNegativeInt,
  sqliteFalse,
  sqliteTrue,
} from '@evolu/common';
import { ActivityId, grantsSchema, openGrantsStore, stored } from './evoluStore';
import type { Access, GrantKey } from './groups';
import type { Basis, GrantRow, SiteRow } from './grantsModel';

/** The trust rule's records of one site at one address. */
export interface RecordRow {
  readonly site: string;
  readonly pubkey: string;
  readonly address: string;
  readonly lastSigned: string;
  readonly added: readonly string[];
  readonly created: boolean;
}

/** One request signed or decrypted in the user's name. */
export interface ActivityRow {
  readonly id: string;
  readonly site: string;
  readonly pubkey: string;
  /** ISO date. */
  readonly at: string;
  readonly method: string;
  readonly kind: number | null;
  readonly eventId: string | null;
  /** A short preview of public content; never private text. */
  readonly summary: string | null;
  readonly silent: boolean;
  /** The grant that let it through without a question (`group:level` or `group@host`). */
  readonly group: string | null;
  /** The first event at its address. */
  readonly created: boolean;
}

export interface GrantsSnapshot {
  readonly grants: readonly GrantRow[];
  readonly sites: readonly SiteRow[];
  readonly records: readonly RecordRow[];
  readonly activity: readonly ActivityRow[];
}

export const EMPTY_SNAPSHOT: GrantsSnapshot = { grants: [], sites: [], records: [], activity: [] };

/** Activity kept per site: the oldest go first. */
export const ACTIVITY_PER_SITE = 200;

export interface GrantsStore {
  /** Synced across devices and sites (the global account's store), or this device only. */
  readonly shared: boolean;
  readonly snapshot: () => GrantsSnapshot;
  readonly subscribe: (listener: () => void) => () => void;
  readonly setGrant: (
    site: string,
    pubkey: string,
    key: GrantKey,
    access: Access,
    basis: Basis
  ) => Promise<void>;
  /** Back to "not set": the next request asks for the group. */
  readonly clearGrant: (site: string, pubkey: string, key: GrantKey) => Promise<void>;
  readonly markSite: (row: SiteRow) => Promise<void>;
  readonly saveRecord: (row: RecordRow) => Promise<void>;
  readonly log: (row: Omit<ActivityRow, 'id'>) => Promise<void>;
  /**
   * Forgets a site for an identity (#303): its grants, its mark, its records and
   * its Activity. Asked again from scratch if the site is paired again.
   */
  readonly forgetSite: (site: string, pubkey: string) => Promise<void>;
  readonly close: () => Promise<void>;
}

/** Whether a row is the site's for the identity. */
const ofSite =
  (site: string, pubkey: string) =>
  (r: { readonly site: string; readonly pubkey: string }): boolean =>
    r.site === site && r.pubkey === pubkey;

const now = () => new Date().toISOString();
const ids = {
  grant: (site: string, pubkey: string, key: string) =>
    createIdFromString<'Grant'>(`grant|${site}|${pubkey}|${key}`),
  site: (site: string, pubkey: string) => createIdFromString<'GrantSite'>(`site|${site}|${pubkey}`),
  record: (site: string, pubkey: string, address: string) =>
    createIdFromString<'Record'>(`record|${site}|${pubkey}|${address}`),
};

/** Activity rows beyond the cap for `site`, oldest first. */
export function overCap(rows: readonly ActivityRow[], site: string, cap = ACTIVITY_PER_SITE) {
  const mine = rows.filter((r) => r.site === site).sort((a, b) => b.at.localeCompare(a.at));
  return mine.slice(cap);
}

// ── In memory, kept in this site's storage ───────────────────────────────────

const LOCAL_KEY = 'nss_grants';

function readLocal(): GrantsSnapshot {
  try {
    const v = JSON.parse(
      localStorage.getItem(LOCAL_KEY) ?? 'null'
    ) as Partial<GrantsSnapshot> | null;
    if (!v) return EMPTY_SNAPSHOT;
    return {
      grants: Array.isArray(v.grants) ? v.grants : [],
      sites: Array.isArray(v.sites) ? v.sites : [],
      records: Array.isArray(v.records) ? v.records : [],
      activity: Array.isArray(v.activity) ? v.activity : [],
    };
  } catch {
    return EMPTY_SNAPSHOT;
  }
}

/** The rows kept on this device, in this site's storage. */
export function localGrants(): GrantsStore {
  let snap = readLocal();
  const listeners = new Set<() => void>();
  const write = async (next: GrantsSnapshot) => {
    snap = next;
    try {
      localStorage.setItem(LOCAL_KEY, JSON.stringify(next));
    } catch {
      // storage blocked: lasts for this page
    }
    for (const l of listeners) l();
  };
  const without = <T extends { site: string; pubkey: string }>(
    rows: readonly T[],
    same: (r: T) => boolean
  ) => rows.filter((r) => !same(r));
  return {
    shared: false,
    snapshot: () => snap,
    subscribe: (l) => {
      listeners.add(l);
      return () => listeners.delete(l);
    },
    setGrant: (site, pubkey, key, access, basis) =>
      write({
        ...snap,
        grants: [
          ...without(snap.grants, (r) => r.site === site && r.pubkey === pubkey && r.key === key),
          { site, pubkey, key, access, basis, at: now() },
        ],
      }),
    clearGrant: (site, pubkey, key) =>
      write({
        ...snap,
        grants: without(
          snap.grants,
          (r) => r.site === site && r.pubkey === pubkey && r.key === key
        ),
      }),
    markSite: (row) =>
      write({
        ...snap,
        sites: [...without(snap.sites, (r) => r.site === row.site && r.pubkey === row.pubkey), row],
      }),
    saveRecord: (row) =>
      write({
        ...snap,
        records: [
          ...without(
            snap.records,
            (r) => r.site === row.site && r.pubkey === row.pubkey && r.address === row.address
          ),
          row,
        ],
      }),
    log: (row) => {
      const all = [...snap.activity, { ...row, id: crypto.randomUUID() }];
      const drop = new Set(overCap(all, row.site).map((r) => r.id));
      return write({ ...snap, activity: all.filter((r) => !drop.has(r.id)) });
    },
    forgetSite: (site, pubkey) =>
      write({
        grants: without(snap.grants, ofSite(site, pubkey)),
        sites: without(snap.sites, ofSite(site, pubkey)),
        records: without(snap.records, ofSite(site, pubkey)),
        activity: without(snap.activity, ofSite(site, pubkey)),
      }),
    close: async () => {},
  };
}

// ── Evolu: the global account's store ────────────────────────────────────────

const q = createQueryBuilder(grantsSchema);

const grantRows = q((db) =>
  db
    .selectFrom('grant')
    .select(['site', 'pubkey', 'key', 'access', 'basis', 'at'])
    .where('isDeleted', 'is not', sqliteTrue)
);
const siteRows = q((db) =>
  db
    .selectFrom('grantSite')
    .select(['site', 'pubkey', 'since', 'own'])
    .where('isDeleted', 'is not', sqliteTrue)
);
const recordRows = q((db) =>
  db
    .selectFrom('record')
    .select(['site', 'pubkey', 'address', 'lastSigned', 'added', 'created'])
    .where('isDeleted', 'is not', sqliteTrue)
);
const activityRows = q((db) =>
  db
    .selectFrom('activity')
    .select([
      'id',
      'site',
      'pubkey',
      'at',
      'method',
      'kind',
      'eventId',
      'summary',
      'silent',
      'group',
      'created',
    ])
    .where('isDeleted', 'is not', sqliteTrue)
);

const ACCESS: readonly string[] = ['allow', 'ask', 'deny'];
const BASIS: readonly string[] = ['own', 'learned', 'user'];
const str = (v: unknown): v is string => typeof v === 'string' && v.length > 0;

function parseAdded(json: unknown): string[] {
  try {
    const v = JSON.parse(String(json)) as unknown;
    return Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : [];
  } catch {
    return [];
  }
}

// Rows as Evolu returns them (columns may be null after a merge), checked one by one.
type Loose<T> = { readonly [K in keyof T]?: unknown };

const parseGrantRow = (x: Loose<GrantRow>): GrantRow[] =>
  str(x.site) && str(x.pubkey) && str(x.key) && ACCESS.includes(String(x.access))
    ? [
        {
          site: x.site,
          pubkey: x.pubkey,
          key: x.key,
          access: x.access as Access,
          basis: (BASIS.includes(String(x.basis)) ? x.basis : 'user') as Basis,
          at: String(x.at ?? ''),
        },
      ]
    : [];

const parseSiteRow = (x: Loose<SiteRow>): SiteRow[] =>
  str(x.site) && str(x.pubkey)
    ? [{ site: x.site, pubkey: x.pubkey, since: String(x.since ?? ''), own: x.own === sqliteTrue }]
    : [];

const parseRecordRow = (x: Loose<RecordRow>): RecordRow[] =>
  str(x.site) && str(x.pubkey) && str(x.address)
    ? [
        {
          site: x.site,
          pubkey: x.pubkey,
          address: x.address,
          lastSigned: String(x.lastSigned ?? ''),
          added: parseAdded(x.added),
          created: x.created === sqliteTrue,
        },
      ]
    : [];

const parseActivityRow = (x: Loose<ActivityRow>): ActivityRow[] =>
  str(x.site) && str(x.pubkey) && str(x.method)
    ? [
        {
          id: String(x.id),
          site: x.site,
          pubkey: x.pubkey,
          at: String(x.at ?? ''),
          method: x.method,
          kind: typeof x.kind === 'number' ? x.kind : null,
          eventId: str(x.eventId) ? x.eventId : null,
          summary: str(x.summary) ? x.summary : null,
          silent: x.silent === sqliteTrue,
          group: str(x.group) ? x.group : null,
          created: x.created === sqliteTrue,
        },
      ]
    : [];

/** Opens the account's grants store; `secret` is the grant's `grantsKey` (32 bytes). */
export async function openEvoluGrants(secret: Uint8Array): Promise<GrantsStore> {
  const evolu = await openGrantsStore(secret);
  let snap: GrantsSnapshot = EMPTY_SNAPSHOT;
  const listeners = new Set<() => void>();
  const read = async () => {
    const [g, s, r, a] = await Promise.all([
      evolu.loadQuery(grantRows),
      evolu.loadQuery(siteRows),
      evolu.loadQuery(recordRows),
      evolu.loadQuery(activityRows),
    ]);
    snap = {
      grants: g.flatMap(parseGrantRow),
      sites: s.flatMap(parseSiteRow),
      records: r.flatMap(parseRecordRow),
      activity: a.flatMap(parseActivityRow),
    };
    for (const l of listeners) l();
  };
  await read();
  // Rows from other sites and devices arrive through sync.
  const unsubscribe = [grantRows, siteRows, recordRows, activityRows].map((query) =>
    evolu.subscribeQuery(query)(() => void read())
  );
  const text = (v: string) => EvoluString.orThrow(v);
  const bool = (b: boolean) => (b ? sqliteTrue : sqliteFalse);
  const after = (work: () => unknown) => {
    work();
    return read();
  };
  return {
    shared: true,
    snapshot: () => snap,
    subscribe: (l) => {
      listeners.add(l);
      return () => listeners.delete(l);
    },
    setGrant: (site, pubkey, key, access, basis) =>
      after(() =>
        evolu.upsert('grant', {
          id: ids.grant(site, pubkey, key),
          site: text(site),
          pubkey: text(pubkey),
          key: text(key),
          access: text(access),
          basis: text(basis),
          at: DateIso.orThrow(now()),
          isDeleted: sqliteFalse,
        })
      ),
    clearGrant: (site, pubkey, key) =>
      after(() =>
        evolu.upsert('grant', {
          id: ids.grant(site, pubkey, key),
          site: text(site),
          pubkey: text(pubkey),
          key: text(key),
          access: text('ask'),
          basis: text('user'),
          at: DateIso.orThrow(now()),
          isDeleted: sqliteTrue,
        })
      ),
    markSite: (row) =>
      after(() =>
        evolu.upsert('grantSite', {
          id: ids.site(row.site, row.pubkey),
          site: text(row.site),
          pubkey: text(row.pubkey),
          since: DateIso.orThrow(row.since),
          own: bool(row.own),
        })
      ),
    saveRecord: (row) =>
      after(() =>
        evolu.upsert('record', {
          id: ids.record(row.site, row.pubkey, row.address),
          site: text(row.site),
          pubkey: text(row.pubkey),
          address: text(row.address),
          lastSigned: text(row.lastSigned),
          added: text(JSON.stringify(row.added)),
          created: bool(row.created),
        })
      ),
    log: (row) =>
      after(() => {
        evolu.insert('activity', {
          site: text(row.site),
          pubkey: text(row.pubkey),
          at: DateIso.orThrow(row.at),
          method: text(row.method),
          kind: row.kind === null ? null : NonNegativeInt.orThrow(row.kind),
          eventId: row.eventId === null ? null : text(row.eventId),
          summary: row.summary === null ? null : text(row.summary),
          silent: bool(row.silent),
          group: row.group === null ? null : text(row.group),
          created: bool(row.created),
        });
        for (const old of overCap(snap.activity, row.site, ACTIVITY_PER_SITE - 1))
          evolu.update('activity', { id: ActivityId.orThrow(old.id), isDeleted: sqliteTrue });
      }),
    // Each change waits until Evolu stored it (#184): the sign-in window may close next.
    forgetSite: async (site, pubkey) => {
      const mine = ofSite(site, pubkey);
      const gone = { isDeleted: sqliteTrue } as const;
      await Promise.all([
        ...snap.grants
          .filter(mine)
          .map((g) =>
            stored((o) => evolu.update('grant', { id: ids.grant(site, pubkey, g.key), ...gone }, o))
          ),
        ...snap.sites
          .filter(mine)
          .map(() =>
            stored((o) => evolu.update('grantSite', { id: ids.site(site, pubkey), ...gone }, o))
          ),
        ...snap.records
          .filter(mine)
          .map((r) =>
            stored((o) =>
              evolu.update('record', { id: ids.record(site, pubkey, r.address), ...gone }, o)
            )
          ),
        ...snap.activity
          .filter(mine)
          .map((r) =>
            stored((o) => evolu.update('activity', { id: ActivityId.orThrow(r.id), ...gone }, o))
          ),
      ]);
      await read();
    },
    close: async () => {
      for (const u of unsubscribe) u();
      await evolu[Symbol.asyncDispose]();
    },
  };
}
