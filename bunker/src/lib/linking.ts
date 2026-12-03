// Linking sign-ins (#73 D25, review 8; #98). What a login finds when it signs
// in (its own account, an envelope from another account, both, or nothing),
// sealing a link, unlinking from any session with the root, and re-sending the
// stored pointers. The popup's views drive these; no JSX here.

import type { Event, Filter } from 'nostr-tools';
import { getPublicKey } from 'nostr-tools/pure';
import { counterFilter, counterPubkey } from './counter';
import {
  canonicalOrigin,
  deriveEnvelopeOwner,
  deriveIdentity,
  derivePointerD,
  derivePointerKey,
  deriveRoot,
  deriveStoreKey,
} from './derive';
import {
  buildPointer,
  type EnvelopeBody,
  type LinkedIdentity,
  newer,
  type Primary,
  pointerAddress,
  pointerFilter,
  readCopy,
  sealEnvelope,
  unlinkedContent,
} from './envelope';
import type { EnvelopeCopies } from './envelopeStore';
import type { GlobalList, LinkRecord, OpenListOptions } from './globalListModel';
import { listCopyFilter, readListCopy } from './listCopy';
import type { SiteGrant } from './siteGrant';

/** One provider login in the popup: its key and who it is (Web3Auth's user info). */
export interface Login {
  readonly key: Uint8Array;
  readonly provider: string;
  /** Web3Auth's user id for this login (to refuse linking a login to itself, review 8 item 8). */
  readonly userId: string;
  /** Masked email or handle, shown before sealing and after ("a…@gmail.com"). */
  readonly masked: string;
}

export interface LinkingDeps {
  /** Events matching a filter; null when no relay answered. */
  readonly query: (filter: Filter) => Promise<Event[] | null>;
  readonly publish: (events: Event[]) => Promise<void>;
  readonly openCopies: (
    ownerSecret: Uint8Array,
    options?: OpenListOptions
  ) => Promise<EnvelopeCopies>;
  readonly openList: (root: Uint8Array, options?: OpenListOptions) => Promise<GlobalList>;
  readonly now?: () => number;
  /**
   * The widget's sign-in on this origin: don't wait for Evolu's sync once the
   * list's copy on the relays shows this site in use (faster re-sign-in).
   */
  readonly pairedCopyFor?: string;
  /**
   * Background work the caller waits for later (e.g. the sign-in window before
   * it closes, #110). Without it, the Evolu copy's sync is awaited here.
   */
  readonly defer?: (work: Promise<unknown>) => void;
}

const nowS = () => Math.floor(Date.now() / 1000);

/** Closes an envelope copy after a write: its sync deferred when the caller can wait later (#110). */
const closeCopies = async (copies: EnvelopeCopies, deps: Pick<LinkingDeps, 'defer'>) => {
  const closing = copies.close();
  if (deps.defer) deps.defer(closing);
  else await closing;
};
const toHex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const fromHex = (h: string) => Uint8Array.from(h.match(/../g) ?? [], (x) => Number.parseInt(x, 16));

/** What a login found when it signed in. */
export interface Found {
  /** The newest envelope copy for this login (pointer or Evolu), if any. */
  readonly envelope: EnvelopeBody | null;
  /** Evidence that this login is the primary of an account of its own (review 8, item 4). */
  readonly own: boolean;
  /** Every place answered: relays (EOSE) and Evolu synced. "Nothing found" needs this (item 5). */
  readonly answered: boolean;
  /** This login's own global list, opened (reuse it when the login is primary). */
  readonly ownList: GlobalList;
  /** The places that didn't answer (#227): shown with "Couldn't check right now". */
  readonly missing: readonly Unanswered[];
}

/** A place the check reads that may not answer (#227). */
export type Unanswered = 'relays' | 'copy' | 'list';

/** Settles once the list's copy on the relays shows `site` in use; never otherwise. */
const copyPairs = (root: Uint8Array, counterPub: string, site: string, deps: LinkingDeps) =>
  new Promise<void>((resolve) => {
    const origin = canonicalOrigin(site);
    void deps
      .query(listCopyFilter(counterPub))
      .then((events) => readListCopy(events ?? [], root, counterPub))
      .then((read) => {
        if (read?.copy.identities.some((i) => i.sites.includes(origin))) resolve();
      })
      .catch(() => {});
  });

/**
 * Looks up a login: its envelope (pointer and Evolu copy) and evidence of its
 * own account (its global list, its counter event, events by its identity 0).
 */
export async function lookUp(loginKey: Uint8Array, deps: LinkingDeps): Promise<Found> {
  const root = await deriveRoot(loginKey);
  try {
    const address = await pointerAddress(loginKey);
    const owner = await deriveEnvelopeOwner(loginKey);
    const id0 = await deriveIdentity(root, 0);
    const pubkey0 = getPublicKey(id0);
    id0.fill(0);
    const counterPub = await counterPubkey(root);
    // Neither Evolu store is worth waiting for once the relays show the site in use.
    const open: OpenListOptions = deps.pairedCopyFor
      ? { enoughWith: copyPairs(root, counterPub, deps.pairedCopyFor, deps) }
      : {};
    const [pointers, copies, ownList, counter, published] = await Promise.all([
      deps.query(pointerFilter(address)),
      deps.openCopies(owner, open),
      deps.openList(root, open),
      deps.query(counterFilter(counterPub)),
      deps.query({ authors: [pubkey0], limit: 1 }),
    ]);
    owner.fill(0);
    let envelope: EnvelopeBody | null = null;
    for (const e of pointers ?? []) {
      if (e.pubkey === address.pubkey)
        envelope = newer(envelope, await readCopy(e.content, loginKey));
    }
    for (const c of await copies.contents())
      envelope = newer(envelope, await readCopy(c, loginKey));
    await copies.close(0); // only read here
    const rows = await ownList.load();
    const own = rows.length > 0 || (counter?.length ?? 0) > 0 || (published?.length ?? 0) > 0;
    const missing: Unanswered[] = [
      ...(pointers === null || counter === null || published === null ? ['relays' as const] : []),
      ...(copies.synced ? [] : ['copy' as const]),
      // NoRelays: sync off on purpose (tests)
      ...(ownList.synced === 'Synced' || ownList.synced === 'NoRelays' ? [] : ['list' as const]),
    ];
    return { envelope, own, answered: missing.length === 0, ownList, missing };
  } finally {
    root.fill(0);
  }
}

/** What the popup does with a login (#98). */
export type Resolution =
  /** The login's own account (it's a primary). */
  | { readonly kind: 'own' }
  /** An envelope opens another account's root. */
  | {
      readonly kind: 'linked';
      readonly root: Uint8Array;
      readonly primary: Primary;
      /** The envelope's version: a record rebuilt from it must not be older (#142). */
      readonly version: number;
    }
  /** A restricted link: only its identities. */
  | {
      readonly kind: 'restricted';
      readonly envelope: Extract<EnvelopeBody, { scope: 'restricted' }>;
    }
  /** Both: ask which (scenario 61). */
  | {
      readonly kind: 'both';
      readonly root: Uint8Array;
      readonly primary: Primary;
      readonly version: number;
    }
  /**
   * Nothing anywhere, every place answered: "No account uses this sign-in yet"
   * (item 1). `version`: the "unlinked" envelope's, or 0; linking this login
   * again must write a higher one (#155).
   */
  | { readonly kind: 'none'; readonly wasUnlinked: boolean; readonly version: number }
  /** Something didn't answer: "Couldn't check right now. Try again", no create button (item 5). */
  | { readonly kind: 'unknown' };

export function resolve(found: Pick<Found, 'envelope' | 'own' | 'answered'>): Resolution {
  const e = found.envelope;
  const live = e && !('unlinked' in e) ? e : null;
  if (live && live.scope === 'restricted')
    return found.own ? { kind: 'own' } : { kind: 'restricted', envelope: live };
  if (live && live.scope === 'full') {
    const root = fromHex(live.root);
    const link = { root, primary: live.primary, version: live.version };
    return found.own ? { kind: 'both', ...link } : { kind: 'linked', ...link };
  }
  // A login whose own account is found signs in without waiting for the pointer lookup (item 5).
  if (found.own) return { kind: 'own' };
  return found.answered
    ? { kind: 'none', wasUnlinked: e !== null, version: e?.version ?? 0 }
    : { kind: 'unknown' };
}

/** Why linking a login is refused, or null if it may be linked (review 8, items 4 and 8). */
export function linkRefusal(
  current: { readonly key: Uint8Array; readonly userId: string },
  candidate: { readonly key: Uint8Array; readonly userId: string },
  found: Pick<Found, 'envelope' | 'own' | 'answered'>,
  /** This account's root (hex): an envelope already opening it is a link left half-done, linked again. */
  ownRoot?: string
): 'same-login' | 'own-account' | 'linked-elsewhere' | 'unknown' | null {
  if (
    toHex(current.key) === toHex(candidate.key) ||
    (current.userId && current.userId === candidate.userId)
  )
    return 'same-login';
  if (found.own) return 'own-account';
  const e = found.envelope;
  if (e && !('unlinked' in e) && !(ownRoot && e.scope === 'full' && e.root === ownRoot))
    return 'linked-elsewhere';
  return found.answered ? null : 'unknown';
}

/**
 * A full envelope `found` has that already opens this account (`isRoot`): a
 * link left half-done (#112). Its root (to pass to linkRefusal) and version.
 */
export function halfDoneLink(
  found: Pick<Found, 'envelope'>,
  isRoot: (rootHex: string) => boolean
): { readonly root: string; readonly version: number } | null {
  const e = found.envelope;
  return e && 'scope' in e && e.scope === 'full' && isRoot(e.root)
    ? { root: e.root, version: e.version }
    : null;
}

/**
 * The version a new link of a login gets (#155): above the list's record
 * (`previous`), above what was found for the login on relays or in its Evolu
 * copy (`found`, "unlinked" included), and at least the time in seconds, as
 * unlinking does. Lower, the copy keeps "unlinked" as the newer row and the
 * new link never opens.
 */
export const nextLinkVersion = (previous: number, found: number, now: number): number =>
  Math.max(previous + 1, found + 1, now);

/** What a new link opens: the whole account, or chosen identities (a restricted link). */
export type LinkScope =
  | { readonly kind: 'full' }
  | { readonly kind: 'restricted'; readonly identities: readonly LinkedIdentity[] };

/**
 * Seals the root (or chosen identities) for `login`, publishes the pointer,
 * writes the Evolu copy, and returns the record to keep under the root.
 */
export async function sealLink(
  root: Uint8Array,
  login: Login,
  scope: LinkScope,
  primary: Primary,
  version: number,
  deps: LinkingDeps
): Promise<LinkRecord> {
  const now = (deps.now ?? nowS)();
  const body: EnvelopeBody =
    scope.kind === 'full'
      ? { v: 1, version, scope: 'full', root: toHex(root), primary }
      : {
          v: 1,
          version,
          scope: 'restricted',
          identities: scope.identities,
          storeSecret: toHex(crypto.getRandomValues(new Uint8Array(32))),
          primary,
        };
  const sealed = await sealEnvelope(login.key, body);
  const pointerKey = await derivePointerKey(login.key);
  const d = await derivePointerD(login.key);
  const owner = await deriveEnvelopeOwner(login.key);
  try {
    const event = buildPointer(pointerKey, d, sealed, now);
    await deps.publish([event]);
    const copies = await deps.openCopies(owner);
    await copies.write(JSON.stringify(sealed));
    await closeCopies(copies, deps);
    return {
      provider: login.provider,
      masked: login.masked,
      scope: scope.kind === 'full' ? 'full' : scope.identities.map((i) => i.pubkey),
      pointerPubkey: getPublicKey(pointerKey),
      pointerKey: toHex(pointerKey),
      pointerD: d,
      envelopeOwner: toHex(owner),
      version,
      pointerEvent: JSON.stringify(event),
      linkedAt: new Date(now * 1000).toISOString(),
      unlinkedAt: null,
    };
  } finally {
    pointerKey.fill(0);
    owner.fill(0);
  }
}

/**
 * Unlinks from any session with the root (review 8, item 3): a newer plain
 * "unlinked" version in the pointer and the Evolu copy, from the stored keys.
 */
export async function unlinkRecord(link: LinkRecord, deps: LinkingDeps): Promise<LinkRecord> {
  const now = (deps.now ?? nowS)();
  // The list's record may be behind the live envelope (a half-done relink,
  // #112): the "unlinked" version must still be newer. Link versions count up
  // from 1; the time in seconds is always above them (#145).
  const version = Math.max(link.version + 1, now);
  const content = unlinkedContent(version);
  const pointerKey = fromHex(link.pointerKey);
  const event = buildPointer(pointerKey, link.pointerD, content, now);
  pointerKey.fill(0);
  await deps.publish([event]);
  const copies = await deps.openCopies(fromHex(link.envelopeOwner));
  await copies.write(content);
  await closeCopies(copies, deps);
  return {
    ...link,
    version,
    pointerEvent: JSON.stringify(event),
    unlinkedAt: new Date(now * 1000).toISOString(),
  };
}

/**
 * The record of a full link the global list lost or never got (#142), rebuilt
 * from the login: its pointer key, address and envelope owner all derive from
 * the login key. `version` is the envelope's, so unlinking writes a newer one.
 * Nothing is published; the pointer event isn't known here (re-sent from the
 * next version on).
 */
export async function rebuiltLinkRecord(
  login: Login,
  version: number,
  now = nowS()
): Promise<LinkRecord> {
  const pointerKey = await derivePointerKey(login.key);
  const owner = await deriveEnvelopeOwner(login.key);
  try {
    return {
      provider: login.provider,
      masked: login.masked,
      scope: 'full',
      pointerPubkey: getPublicKey(pointerKey),
      pointerKey: toHex(pointerKey),
      pointerD: await derivePointerD(login.key),
      envelopeOwner: toHex(owner),
      version,
      pointerEvent: '',
      linkedAt: new Date(now * 1000).toISOString(),
      unlinkedAt: null,
    };
  } finally {
    pointerKey.fill(0);
    owner.fill(0);
  }
}

/** The stored pointer events, re-sent at each global sign-in (review 8, item 9). */
export function storedPointers(links: readonly LinkRecord[]): Event[] {
  const events: Event[] = [];
  for (const l of links) {
    try {
      events.push(JSON.parse(l.pointerEvent) as Event);
    } catch {
      // unreadable: rewritten at the next change
    }
  }
  return events;
}

/** The record for a login that signs in through an envelope, if the list knows it. */
export async function linkFor(
  loginKey: Uint8Array,
  links: readonly LinkRecord[]
): Promise<LinkRecord | null> {
  const { pubkey } = await pointerAddress(loginKey);
  return links.find((l) => l.pointerPubkey === pubkey) ?? null;
}

/**
 * What a restricted sign-in hands a site (#98): the chosen identity, and a
 * per-site store of its own (from the link's store secret: the site store
 * keys come from the root, which a restricted link never has).
 */
export async function restrictedGrant(
  envelope: Extract<EnvelopeBody, { scope: 'restricted' }>,
  site: string,
  pubkey: string
): Promise<SiteGrant> {
  const chosen = envelope.identities.find((i) => i.pubkey === pubkey);
  if (!chosen) throw new Error('This sign-in doesn’t open that identity');
  const storeKey = await deriveStoreKey(fromHex(envelope.storeSecret), site);
  const grant = {
    storeKey: toHex(storeKey),
    // Opened by a restricted link: its key is with another sign-in too (D13).
    identities: [
      {
        secretKey: chosen.secretKey,
        pubkey: chosen.pubkey,
        label: chosen.label,
        usedElsewhere: true as const,
      },
    ],
    active: chosen.pubkey,
  };
  storeKey.fill(0);
  return grant;
}
