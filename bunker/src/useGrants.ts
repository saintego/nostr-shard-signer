// Permission groups for this site (#272): opens the grants store (the global
// account's, or this device's), marks the site for the identities it uses, and
// gives the message handler and Settings what they read and write. A hook so
// App.tsx doesn't grow (AGENTS.md, Files).
import { type RefObject, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type { SyncGrant } from './lib/evolustrConfirm';
import {
  type AccountContext,
  accessVerdict,
  accountContext,
  findGrant,
  firstUseSince,
  type GrantRow,
  sitesWithChats,
} from './lib/grantsModel';
import {
  type ActivityRow,
  EMPTY_SNAPSHOT,
  type GrantsSnapshot,
  type GrantsStore,
  localGrants,
  openEvoluGrants,
} from './lib/grantsStore';
import { decidingRow, partKey } from './lib/groupParts';
import { type Access, type GrantKey, type GrantTarget, levelTarget } from './lib/groups';
import { hexToBytes } from './lib/hex';
import type { SiteGrant } from './lib/siteGrant';
import type { RecordsIO } from './lib/trustCheck';
import type { KeyInfo } from './types';

interface Deps {
  /** The host page. */
  readonly origin: string;
  /** The identity in use, or null. */
  readonly keyInfo: KeyInfo | null;
  /** An extension or bunker signs: it answers the page itself (D20), no grants. */
  readonly external: boolean;
  /** The global account's grant for this site; null for a site-only account. */
  readonly grant: SiteGrant | null;
  /** Shared sign-in: sensitive questions go to the popup. */
  readonly popupPrompts: boolean;
  /** The groups the app says it needs (#286): Settings marks those unused. */
  readonly declared: readonly GrantTarget[];
}

const seenKey = (pubkey: string) => `nss_activity_seen:${pubkey}`;

const readFlag = (key: string) => {
  try {
    return localStorage.getItem(key);
  } catch {
    return null;
  }
};
const writeFlag = (key: string, value: string | null) => {
  try {
    if (value === null) localStorage.removeItem(key);
    else localStorage.setItem(key, value);
  } catch {
    // storage blocked: lasts for this page
  }
};

export interface Grants {
  readonly snapshot: GrantsSnapshot;
  /** Synced with the account (the global account's store). */
  readonly shared: boolean;
  /** How the identity is signed in on this site, and whether it's the own site. */
  readonly account: (pubkey: string) => AccountContext;
  readonly row: (pubkey: string, key: GrantKey) => GrantRow | undefined;
  readonly setAccess: (
    pubkey: string,
    target: GrantTarget,
    access: Access,
    learned?: boolean
  ) => void;
  readonly clearAccess: (pubkey: string, key: GrantKey) => void;
  /**
   * An answer to a question about the target's group: the group's setting,
   * and its part back to it, so "Allow all" covers the kind that asked (#295).
   */
  readonly answerGroup: (pubkey: string, target: GrantTarget, access: Access) => void;
  /** Dates a used Allow again, so it doesn't go back to Not set (#295). */
  readonly touch: (pubkey: string, row: GrantRow) => void;
  /** The groups the app says it needs (#286). */
  readonly declared: readonly GrantTarget[];
  /** Other sites that may read the identity's private chats. */
  readonly alsoReading: (pubkey: string) => string[];
  readonly records: (pubkey: string) => RecordsIO;
  readonly log: (row: Omit<ActivityRow, 'id' | 'site'>) => void;
  /** Events this site signed (Activity), for deletions of its own posts. */
  readonly signedHere: (pubkey: string) => ReadonlySet<string>;
  /**
   * A grant was first used without a question on this site (not the account's
   * own) since the user last looked: the avatar's dot.
   */
  readonly unseen: boolean;
  readonly markSeen: () => void;
  /** "Treat this site like the account's own" (#272): only from the signer's popup. */
  readonly markOwn: (pubkey: string, own: boolean) => void;
  /** This site's Sync group, for the app key's prompt (#241). */
  readonly syncRef: RefObject<SyncGrant | null>;
}

export function useGrants({
  origin,
  keyInfo,
  external,
  grant,
  popupPrompts,
  declared,
}: Deps): Grants {
  const pubkey = external ? null : (keyInfo?.publicKeyHex ?? null);
  const syncRef = useRef<SyncGrant | null>(null);
  const [storeState, setStoreState] = useState<{ key: string | null; store: GrantsStore }>(() => ({
    key: null,
    store: localGrants(),
  }));
  const { store } = storeState;
  const storeRef = useRef(store);
  storeRef.current = store;
  const [snapshot, setSnapshot] = useState<GrantsSnapshot>(EMPTY_SNAPSHOT);
  const [seen, setSeen] = useState<string>('');
  const grantsKey = grant?.grantsKey ?? null;

  // The global account's store when the grant has its key; this device's otherwise.
  useEffect(() => {
    if (!grantsKey) {
      setStoreState({ key: null, store: localGrants() });
      return;
    }
    // Leave the previous account's store immediately on switch (#307).
    setStoreState({ key: null, store: localGrants() });
    let open: GrantsStore | null = null;
    let stale = false;
    openEvoluGrants(hexToBytes(grantsKey)).then(
      (s) => {
        if (stale) return void s.close();
        open = s;
        setStoreState({ key: grantsKey, store: s });
      },
      (e: unknown) => {
        console.warn('[signer] grants store: kept on this device', e);
        if (!stale) setStoreState({ key: grantsKey, store: localGrants() });
      }
    );
    return () => {
      stale = true;
      void open?.close();
    };
  }, [grantsKey]);

  useEffect(() => {
    setSnapshot(store.snapshot());
    return store.subscribe(() => setSnapshot(store.snapshot()));
  }, [store]);

  useEffect(() => {
    setSeen(pubkey ? (readFlag(seenKey(pubkey)) ?? '') : '');
  }, [pubkey]);

  // This site uses the grant's identities: its row tells other sites (#272 b),
  // and dates the own site's first week. Wait until the matching store is open (#307).
  useEffect(() => {
    if (!grant || storeState.key !== grantsKey) return;
    const known = store.snapshot().sites;
    for (const i of grant.identities) {
      const row = known.find((r) => r.site === origin && r.pubkey === i.pubkey);
      if (row && (row.own || !i.own)) continue;
      void store.markSite({
        site: origin,
        pubkey: i.pubkey,
        since: row?.since ?? new Date().toISOString(),
        own: i.own === true,
      });
    }
  }, [grant, grantsKey, storeState.key, store, origin]);

  const account = useCallback(
    (pk: string): AccountContext => accountContext(grant, snapshot.sites, origin, pk, Date.now()),
    [grant, snapshot, origin]
  );

  const unseen = useMemo(
    () =>
      !!pubkey && !account(pubkey).own && firstUseSince(snapshot.activity, origin, pubkey, seen),
    [account, snapshot, origin, pubkey, seen]
  );

  const grants: Grants = {
    syncRef,
    snapshot,
    shared: store.shared,
    account,
    row: (pk, key) => findGrant(snapshot.grants, origin, pk, key),
    setAccess: (pk, target, access, learned = false) =>
      void storeRef.current.setGrant(origin, pk, target.key, access, learned ? 'learned' : 'user'),
    clearAccess: (pk, key) => void storeRef.current.clearGrant(origin, pk, key),
    answerGroup: (pk, target, access) => {
      void storeRef.current.setGrant(origin, pk, target.key, access, 'user');
      const key = partKey(target);
      if (key && findGrant(snapshot.grants, origin, pk, key))
        void storeRef.current.clearGrant(origin, pk, key);
    },
    touch: (pk, row) => void storeRef.current.setGrant(origin, pk, row.key, row.access, row.basis),
    declared,
    alsoReading: (pk) =>
      sitesWithChats(snapshot.grants, origin, pk).map((s) => {
        try {
          return new URL(s).host;
        } catch {
          return s;
        }
      }),
    records: (pk) => ({
      at: (address) => {
        const r = storeRef.current
          .snapshot()
          .records.find((x) => x.site === origin && x.pubkey === pk && x.address === address);
        return r ? { lastSigned: r.lastSigned, added: r.added } : undefined;
      },
      save: (address, lastSigned, added, created) =>
        void storeRef.current.saveRecord({
          site: origin,
          pubkey: pk,
          address,
          lastSigned,
          added,
          created,
        }),
    }),
    log: (row) => void storeRef.current.log({ ...row, site: origin }),
    signedHere: (pk) =>
      new Set(
        storeRef.current
          .snapshot()
          .activity.filter((a) => a.site === origin && a.pubkey === pk && a.eventId)
          .map((a) => a.eventId as string)
      ),
    unseen,
    markSeen: () => {
      if (!pubkey) return;
      const at = new Date().toISOString();
      writeFlag(seenKey(pubkey), at);
      setSeen(at);
    },
    markOwn: (pk, own) => {
      const row = snapshot.sites.find((r) => r.site === origin && r.pubkey === pk);
      void storeRef.current.markSite({
        site: origin,
        pubkey: pk,
        since: row?.since ?? new Date().toISOString(),
        own,
      });
    },
  };
  syncRef.current = pubkey ? syncGrant(grants, pubkey, popupPrompts) : null;
  return grants;
}

/** The app key opens its synced data: Sync's `read` part (#295). */
const SYNC: GrantTarget = { ...levelTarget('sync', 'create'), part: 'read' };

/** This site's Sync group, for the app key's prompt (#241): Allow skips it, Deny refuses. */
export const syncGrant = (grants: Grants, pubkey: string, popupPrompts: boolean): SyncGrant => ({
  access: () => {
    const now = Date.now();
    const v = accessVerdict(
      SYNC,
      decidingRow(SYNC, (k) => grants.row(pubkey, k), now),
      grants.account(pubkey),
      now,
      popupPrompts
    );
    if (v.action === 'learn') grants.setAccess(pubkey, SYNC, 'allow', true);
    if (v.action === 'sign' || v.action === 'learn') return 'allow';
    return v.action === 'refuse' ? 'deny' : undefined;
  },
  set: (access) => grants.setAccess(pubkey, SYNC, access),
});
