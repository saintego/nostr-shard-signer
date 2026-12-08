// The global account in the sign-in popup (#73 D8, D12, D15; #84): after the
// global login, the root lives here, in the popup's memory, until it closes.
// Reads the global list and the counter, and does what the user picks:
// pair an identity with the site, create one, unpair one. Then hands the site
// its grant (siteGrant.ts). No JSX: GlobalSignInPopupView renders it.

import type { Event, Filter } from 'nostr-tools';
import { finalizeEvent, getPublicKey } from 'nostr-tools/pure';
import { openAccountCopy } from './accountCopy';
import { openAccountLinks } from './accountLinks';
import { collectBackupEvents } from './backupEvents';
import { buildBackupFile } from './backupFile';
import { counterFilter, counterPubkey, nextIndex, readCounter } from './counter';
import { counterWrites } from './counterWrites';
import { canonicalOrigin, deriveIdentity, deriveRoot } from './derive';
import type { Primary } from './envelope';
import {
  type GlobalList,
  type LinkRecord,
  type ListedIdentity,
  listNext,
  type OpenListOptions,
  pairedWith,
} from './globalListModel';
import { grantFromRoot } from './identity';
import type { LinkingDeps, Login } from './linking';
import { listCopyFilter } from './listCopy';
import { buildMarker, type MarkerReading, markerFilter, readMarker } from './marker';
import { exportMasterKey } from './masterKey';
import { MAX_SITE_IDENTITIES, type SiteGrant } from './siteGrant';

export interface AccountDeps {
  /** Opens the global list for the root (Evolu in memory, globalList.ts). */
  readonly openList: (root: Uint8Array, options?: OpenListOptions) => Promise<GlobalList>;
  /** Forgets a site's grants, records and Activity for an identity (#303): forgetSite.ts. */
  readonly forgetGrants?: (root: Uint8Array, site: string, pubkey: string) => Promise<void>;
  /** Events matching a filter on the signer's relays; null when they can't say (#139). */
  readonly query: (filter: Filter) => Promise<Event[] | null>;
  /** The same, waiting for every relay: before a write that builds on it (#140). Default: `query`. */
  readonly queryAll?: (filter: Filter) => Promise<Event[] | null>;
  /** Publishes the signer's own events (relayPublish.ts). */
  readonly publish: (events: Event[]) => Promise<void>;
  /** Publishes one event and says whether at least two relays took it: the list's copy (#156). */
  readonly publishChecked?: (event: Event) => Promise<boolean>;
  readonly now?: () => number;
  /** Own-clientId sites: this site login's marker address (D7), from the widget. */
  readonly markerAddress?: string;
  /** Linking (D25, #98): a linked login's own Evolu database. */
  readonly openCopies?: LinkingDeps['openCopies'];
  /** Who created the account (D25): the primary provider, masked. */
  readonly primary?: Primary;
  /** Signed in through an envelope: that login's pointer pubkey. */
  readonly viaPointer?: string;
  /**
   * 'site': opened in the widget, inside the site's page (#122, #138): keep
   * only what this site needs. Stored keys of identities not paired here are
   * dropped, link records are dropped once the sign-in's own was checked, and
   * pointers aren't re-sent. The window opens the whole account.
   */
  readonly scope?: 'site';
  /** That login and its envelope's version: to list the link again if the list lost it (#142). */
  readonly viaLogin?: { readonly login: Login; readonly version: number };
  /** Background work to wait for later (LinkingDeps.defer, #110). */
  readonly defer?: (work: Promise<unknown>) => void;
  /** The lookup already found this account (lookUp's `own`): never new (#136). */
  readonly knownExisting?: boolean;
  /**
   * The lookup answered in full and found nothing, not even an event by
   * identity 0 (resolve's "none"): new without checking again, and identity 0
   * has no profile.
   */
  readonly provenNew?: boolean;
}

export interface GlobalAccount {
  /** Every identity of the account, with where it's paired. */
  readonly list: readonly ListedIdentity[];
  /** The identities already paired with this site. */
  readonly paired: readonly ListedIdentity[];
  /** False when Evolu didn't sync: names and pairings may be missing (never identities). */
  readonly complete: boolean;
  /**
   * A first sign-in, proven (#136): the list is empty and synced, the relays
   * answered without a counter, and the lookup found nothing.
   */
  readonly isNew: boolean;
  /** Not new, yet the list is empty: Evolu's copy was lost or didn't sync (#136, #137). */
  readonly listMissing: boolean;
  /** The list was empty and came back from its copy on the relays (#147). */
  readonly listRestored: boolean;
  /**
   * The list is missing, and the relays' counter says the account only ever
   * had identity 0: it can be used again without asking (no other identity to
   * keep apart from it, #136).
   */
  readonly onlyIdentity0: boolean;
  /** The identity has no profile (kind 0) on relays that answered: one may be offered (#136). */
  readonly profileFree: (pubkey: string) => Promise<boolean>;
  readonly pair: (pubkey: string) => Promise<void>;
  /**
   * Publishes a name and picture (kind 0) for one of the account's identities
   * (D15), only when it has no profile yet (#136): false when it didn't.
   */
  readonly publishProfile: (pubkey: string, profile: NewProfile) => Promise<boolean>;
  readonly unpair: (pubkey: string) => Promise<void>;
  /** Removes `site` from an identity (#303): the pairing, and the site's grants, records and Activity. */
  readonly removeSite: (pubkey: string, site: string) => Promise<void>;
  /**
   * Creates the next identity (D12), paired with this site. With `profile`
   * (D15: the user chose to use their Google name and picture), its kind-0
   * profile is published.
   */
  readonly create: (label: string | null, profile?: NewProfile) => Promise<ListedIdentity>;
  /** The site's grant with `activePubkey` active; the identity must be paired. */
  readonly grant: (activePubkey: string) => Promise<SiteGrant>;
  /** The master key as text (D10): NIP-49 with a password, else nsec. */
  readonly exportMasterKey: (password?: string) => string;
  /** The encrypted backup file (D10), as JSON text. */
  readonly backupFile: () => Promise<string>;
  /**
   * Own-clientId sites: what the marker at this site login's address says (D7):
   * null without an address; 'none', 'paired', 'unpaired', 'not-yours'
   * (another global account's, or forged) or 'unreadable'.
   */
  readonly markerStatus: MarkerReading['status'] | null;
  /**
   * The signed marker to hand the site (JSON): the current "paired" one, or a
   * new one if there's none yet or it says "unpaired" (published first).
   * Undefined without an address.
   */
  readonly siteMarker: () => Promise<string | undefined>;
  /** Leaving the global account on this site: a newer "unpaired" marker, published (D7). */
  readonly leaveSite: () => Promise<void>;
  /**
   * "Use this account on other sites" (D9): a site-only account's key becomes
   * a stored identity, marked "used elsewhere", created on this site and not
   * paired with it (its own site keeps using the site login). Its pubkey.
   */
  readonly addStored: (secretKeyHex: string) => Promise<string>;
  /** The provider the account was created with (D25), when known. */
  readonly primary: Primary | null;
  /** Linked sign-ins (D25), linked and unlinked. */
  readonly links: readonly LinkRecord[];
  /** Signed in through a sign-in this account unlinked: when (ISO), else null (review 8, item 3). */
  readonly unlinkedVia: string | null;
  /** This sign-in opened the account but wasn't listed; it is now (#142). */
  readonly relistedLink: { readonly provider: string; readonly masked: string } | null;
  /**
   * Links another sign-in (proven in this popup session) to this account:
   * 'full', or a restricted link to these identities (pubkeys, #98). `after`:
   * the version found for it ("unlinked" or a link left half-done), so the
   * new one is newer (#155).
   */
  readonly link: (login: Login, scope: 'full' | readonly string[], after?: number) => Promise<void>;
  /** Whether `rootHex` is this account's root (an envelope that opens this account). */
  readonly isRoot: (rootHex: string) => boolean;
  /** Unlinks a sign-in from this session, with the stored keys (review 8, item 3). */
  readonly unlink: (pointerPubkey: string) => Promise<void>;
  /** Waits for the list to sync, then wipes the root. */
  readonly close: () => Promise<void>;
}

export interface NewProfile {
  readonly name?: string;
  readonly picture?: string;
}

const fromHexKey = (h: string) =>
  Uint8Array.from(h.match(/../g) ?? [], (x) => Number.parseInt(x, 16));

const nowS = () => Math.floor(Date.now() / 1000);

/**
 * Opens the account for `site` from the global login key (wiped here). The
 * root stays inside the returned object until `close`.
 */
export async function openGlobalAccount(
  loginKey: Uint8Array,
  site: string,
  deps: AccountDeps
): Promise<GlobalAccount> {
  const root = await deriveRoot(loginKey);
  loginKey.fill(0);
  return openGlobalAccountFromRoot(root, site, deps);
}

/** What the lookup found says more than the counter. */
const provesNew = (deps: AccountDeps, counterProvesNew: boolean): boolean =>
  deps.knownExisting !== true && (deps.provenNew === true || counterProvesNew);

/** The list, or identity 0 alone when it's empty. */
const withIdentity0 = (all: ListedIdentity[], pubkey0: string): ListedIdentity[] =>
  all.length > 0
    ? all
    : [
        {
          pubkey: pubkey0,
          index: 0,
          storedKey: null,
          label: null,
          createdOn: null,
          usedElsewhere: false,
          sites: [],
        },
      ];

/** In the site's frame, no keys of identities that aren't paired with it (#138). */
const inScope = (
  all: readonly ListedIdentity[],
  scope: AccountDeps['scope'],
  origin: string
): ListedIdentity[] =>
  scope === 'site'
    ? all.map((i) => (i.storedKey && !i.sites.includes(origin) ? { ...i, storedKey: null } : i))
    : [...all];

/**
 * Opens the account from its root: derived from the primary login, or opened
 * from a linked sign-in's envelope (D25). The root is kept (and wiped at
 * `close`): pass a copy if the caller keeps its own.
 */
export async function openGlobalAccountFromRoot(
  root: Uint8Array,
  site: string,
  deps: AccountDeps
): Promise<GlobalAccount> {
  const origin = canonicalOrigin(site);
  const now = deps.now ?? nowS;
  const list = await deps.openList(root);
  const counterPub = await counterPubkey(root);
  const address = deps.markerAddress;
  const [rows, counterEvents, markerEvents, copyEvents] = await Promise.all([
    list.load(),
    deps.query(counterFilter(counterPub)),
    // Every relay (#176): a stale "paired" mustn't hide a newer "unpaired".
    address ? (deps.queryAll ?? deps.query)(markerFilter(address)) : Promise.resolve(null),
    deps.query(listCopyFilter(counterPub)),
  ]);
  const complete = list.synced === 'Synced' || list.synced === 'NoRelays'; // NoRelays: sync off on purpose (tests)
  // A lost list comes back from its copy on the relays (#147, #156): into
  // Evolu when it synced, else shown from the copy.
  const copy = await openAccountCopy({
    ...{ root, counterPub, list, rows, complete, origin, now, deps },
    quick: copyEvents,
  });
  const opened = copy.opened;
  const listRestored = copy.restored;
  let marker: MarkerReading | null = address
    ? await readMarker(markerEvents ?? [], root, origin, address)
    : null;
  /** A marker newer than the one at the address, so relays keep it (D7, C13). */
  const writeMarker = async (state: 'paired' | 'unpaired') => {
    if (!address) return undefined;
    const previous = marker && 'event' in marker ? marker.event.created_at : 0;
    const event = await buildMarker(root, origin, address, state, Math.max(now(), previous + 1));
    await deps.publish([event]);
    marker = { status: state, event };
    return JSON.stringify(event);
  };
  const forScope = (all: readonly ListedIdentity[]) => inScope(all, deps.scope, origin);
  let current = forScope(opened);
  // Linked sign-ins (D25): records, relisting (#142), what the widget keeps (#138).
  const accountLinks = await openAccountLinks(root, list, deps, now, () => current);
  const relayCounter = counterEvents ? await readCounter(counterEvents, root) : null;

  const pubkeyOf = async (index: number) => {
    const k = await deriveIdentity(root, index);
    try {
      return getPublicKey(k);
    } finally {
      k.fill(0);
    }
  };
  const usedOnRelays = async (index: number) =>
    ((await deps.query({ authors: [await pubkeyOf(index)], limit: 1 })) ?? []).length > 0;
  const reload = async () => {
    current = forScope(await list.load());
    // The list's copy on the relays (#147); checked, so in the background when it can be.
    const saving = copy.save(current).catch(() => {});
    if (deps.defer) deps.defer(saving);
    else await saving;
  };
  const find = (pubkey: string) => current.find((i) => i.pubkey === pubkey);

  // Counter writes read every relay first and never lower it (#140).
  const { full: fullCounter, write: writeCounter } = counterWrites(root, counterPub, deps, now);

  const create = async (label: string | null, profile?: NewProfile) => {
    // A write follows: read the counter from every relay first (#140).
    const relays = await fullCounter();
    // TODO(#87): the backup's counter joins these sources.
    const index = await nextIndex(
      {
        relays: relays === undefined ? relayCounter : relays,
        evolu: listNext(current),
        backup: null,
      },
      usedOnRelays
    );
    const pubkey = await pubkeyOf(index);
    await list.addDerived(index, pubkey, origin, label);
    await list.pair(pubkey, origin);
    // Relays keep only the newest counter: never publish one without having
    // read every relay's, or a lower value could replace a higher one (#140).
    if (relays !== undefined) await writeCounter(index + 1, relays);
    const events: Event[] = [];
    if (profile && (profile.name || profile.picture)) {
      const k = await deriveIdentity(root, index);
      events.push(
        finalizeEvent({ kind: 0, created_at: now(), tags: [], content: JSON.stringify(profile) }, k)
      );
      k.fill(0);
    }
    if (events.length) await deps.publish(events);
    await reload();
    return (
      find(pubkey) ?? {
        pubkey,
        index,
        label,
        createdOn: origin,
        storedKey: null,
        usedElsewhere: false,
        sites: [origin],
      }
    );
  };

  // New only on evidence (#136): an empty list that didn't sync, relays that
  // didn't answer, or anything the lookup found, mean an existing account.
  const counterProvesNew = complete && counterEvents !== null && relayCounter === null;
  const isNew = current.length === 0 && !copy.found && provesNew(deps, counterProvesNew);
  const listMissing = current.length === 0 && !isNew;
  // Pairs identity 0 without asking: decided on a read of every relay, like a
  // write (#158). A quick read could miss a higher counter on a slower relay.
  const onlyIdentity0 = listMissing && relayCounter === 1 && (await fullCounter()) === 1;
  // A counter missing although the list knows identities (relays didn't
  // answer at creation, #136): write it now, from the synced list only.
  const listed = current.map((i) => i.index ?? 0);
  if (!isNew && counterProvesNew && listed.length > 0)
    void writeCounter(Math.max(...listed) + 1).catch(() => {});
  const pubkey0 = await pubkeyOf(0);
  const profileFree = async (pubkey: string) => {
    // The lookup already saw no event at all by identity 0.
    if (isNew && deps.provenNew === true && pubkey === pubkey0) return true;
    const found = await deps.query({ kinds: [0], authors: [pubkey], limit: 1 });
    return found !== null && found.length === 0;
  };
  // A first sign-in, or a new device that didn't sync: identity 0 exists for
  // sure (it's derived), so it's listed even without Evolu (never a second
  // account, D5).
  current = withIdentity0(current, pubkey0);

  return {
    get list() {
      return current;
    },
    get paired() {
      return pairedWith(current, origin);
    },
    complete,
    isNew,
    listMissing,
    listRestored,
    onlyIdentity0,
    profileFree,
    pair: async (pubkey) => {
      const i = find(pubkey);
      if (!i) throw new Error('Not an identity of this account');
      // Identity 0 on a first sign-in (or an unsynced device) isn't in Evolu yet.
      const known = (await list.load()).some((r) => r.pubkey === pubkey);
      // Where it was made is known only for a new account (#272: the own
      // site); on a device whose list didn't sync, it stays unknown.
      if (!known && i.index !== null)
        await list.addDerived(i.index, pubkey, i.createdOn ?? (isNew ? origin : null), i.label);
      await list.pair(pubkey, origin);
      // A new account gets its counter event at once: a witness on relays that
      // it exists (review 8, item 4); only after reading the relays' one.
      if (isNew && counterEvents && relayCounter === null) await writeCounter(1);
      await reload();
    },
    publishProfile: async (pubkey, profile) => {
      const i = find(pubkey);
      if (!i) throw new Error('Not an identity of this account');
      // Never over an existing profile, nor when the relays can't say (#136).
      if (!(await profileFree(pubkey))) return false;
      const k = i.storedKey ? fromHexKey(i.storedKey) : await deriveIdentity(root, i.index ?? 0);
      const event = finalizeEvent(
        { kind: 0, created_at: now(), tags: [], content: JSON.stringify(profile) },
        k
      );
      k.fill(0);
      await deps.publish([event]);
      return true;
    },
    unpair: async (pubkey) => {
      await list.unpair(pubkey, origin);
      await reload();
    },
    removeSite: async (pubkey, site) => {
      // Its grants first: if that fails, the site is still listed, to try again.
      if (!deps.forgetGrants) throw new Error('Removing a site isn’t available here');
      await deps.forgetGrants(root, site, pubkey);
      await list.unpair(pubkey, site);
      await reload();
    },
    create,
    grant: async (activePubkey) => {
      const paired = pairedWith(current, origin).filter(
        (i) => i.index !== null || i.storedKey !== null
      );
      const active = paired.find((i) => i.pubkey === activePubkey);
      if (!active) throw new Error('That identity is not paired with this site');
      // The widget takes at most MAX_SITE_IDENTITIES: the active one and the
      // first others, instead of an answer it would refuse (#145).
      const kept = new Set(
        [active, ...paired.filter((i) => i !== active)].slice(0, MAX_SITE_IDENTITIES)
      );
      const chosen = paired.filter((i) => kept.has(i)); // in the list's order
      return grantFromRoot(
        root,
        origin,
        chosen.map((i) => {
          // The account's own site (#272): only from the list's record of
          // where it was made; a missing record means no own site (fail closed).
          const marks = {
            label: i.label,
            usedElsewhere: i.usedElsewhere,
            own: i.createdOn === origin,
            pairedElsewhere: i.sites.some((s) => s !== origin),
          };
          return i.storedKey !== null
            ? { storedKey: i.storedKey, ...marks }
            : { index: i.index as number, ...marks };
        }),
        activePubkey
      );
    },
    get markerStatus() {
      return marker?.status ?? null;
    },
    siteMarker: async () => {
      if (!address) return undefined;
      if (marker?.status === 'paired') return JSON.stringify(marker.event);
      return writeMarker('paired');
    },
    addStored: async (secretKeyHex) => {
      const pubkey = getPublicKey(
        Uint8Array.from(secretKeyHex.match(/../g) ?? [], (x) => Number.parseInt(x, 16))
      );
      if (!find(pubkey)) await list.addStored(secretKeyHex, pubkey, origin, null);
      await reload();
      return pubkey;
    },
    leaveSite: async () => {
      await writeMarker('unpaired');
    },
    primary: deps.primary ?? null,
    get links() {
      return accountLinks.all;
    },
    unlinkedVia: accountLinks.unlinkedVia,
    relistedLink: accountLinks.relistedLink,
    isRoot: (rootHex) =>
      rootHex === Array.from(root, (x) => x.toString(16).padStart(2, '0')).join(''),
    link: async (login, scope, after = 0) => {
      await accountLinks.link(login, scope, after);
      current = forScope(await list.load()); // restricted links mark identities (D13)
    },
    unlink: accountLinks.unlink,
    exportMasterKey: (password) => exportMasterKey(root, password),
    backupFile: async () =>
      buildBackupFile({
        v: 1,
        root: Array.from(root, (x) => x.toString(16).padStart(2, '0')).join(''),
        counter: Math.max(relayCounter ?? 0, listNext(current) ?? 0, 1),
        identities: current,
        links: accountLinks.all,
        createdAt: new Date(now() * 1000).toISOString(),
        // From every relay: the copies "Publish again" sends back (#146).
        events: await collectBackupEvents(
          counterPub,
          current.map((i) => i.pubkey),
          accountLinks.all.map((l) => l.pointerEvent),
          deps.queryAll ?? deps.query
        ),
      }),
    close: async () => {
      try {
        await list.close();
      } finally {
        root.fill(0);
      }
    },
  };
}
