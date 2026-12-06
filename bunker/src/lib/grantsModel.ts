// What each site may do, per identity (#272), pure. The rows live in the grants
// store (grantsStore.ts): one Evolu owner for the whole account, so a site's
// widget also sees what other sites may do. This decides, for one request's
// group (groups.ts), whether it runs, asks, or is refused.

import {
  type Access,
  CROSS_SITE_GROUPS,
  type GrantKey,
  type GrantTarget,
  isHostGroup,
  POPUP_GROUPS,
  parseGrantKey,
} from './groups';
import type { SiteGrant } from './siteGrant';

/** Who set a grant: the own site's defaults, learned in its first week, or the user. */
export type Basis = 'own' | 'learned' | 'user';

export interface GrantRow {
  readonly site: string;
  readonly pubkey: string;
  readonly key: GrantKey;
  readonly access: Access;
  readonly basis: Basis;
  /** ISO date. */
  readonly at: string;
}

/** A site that uses an identity: when the widget first saw it there, and whether it's own. */
export interface SiteRow {
  readonly site: string;
  readonly pubkey: string;
  /** ISO date. */
  readonly since: string;
  /** The account's own site (where the identity was made), or marked so by the user. */
  readonly own: boolean;
}

/** How the identity is signed in on this site. */
export interface AccountContext {
  /**
   * `site-only`: the site's own login is the identity (its own clientId); the
   * site's owner can get the key anyway. `global`: the shared global account.
   */
  readonly kind: 'site-only' | 'global';
  /** This site is the identity's own (#272 section 3). */
  readonly own: boolean;
  /** Own site: since when (ms), for the first week's learning. */
  readonly ownSince: number;
  /** Other sites that use the identity (pairings and the store's site rows). */
  readonly otherSites: readonly string[];
}

/** The own site's first week: groups it uses then are allowed (#272 review, item 1c). */
export const LEARNING_MS = 7 * 24 * 60 * 60 * 1000;

/**
 * Set to Allow on every site until the user changes it (#272, decided): public
 * posts can be fixed by posting again; the avatar shows them and Activity
 * lists them.
 */
export const ALLOWED_BY_DEFAULT: ReadonlySet<GrantKey> = new Set(['posting:create']);

/** After this many refusals in a row, the question offers "Stop asking this site". */
export const STOP_ASKING_AFTER = 3;

export type AccessVerdict =
  | { readonly action: 'sign' }
  /** Allowed: record it as learned in the own site's first week. */
  | { readonly action: 'learn' }
  | { readonly action: 'refuse' }
  /** Ask about this request (the group is set to Ask). */
  | { readonly action: 'ask-request' }
  /** Ask for the group: Allow, Ask each time or Deny. */
  | { readonly action: 'ask-group'; readonly popup: boolean; readonly reconfirm: boolean };

/** The grant for this site, identity and target, if the user (or the defaults) set one. */
export const findGrant = (
  rows: readonly GrantRow[],
  site: string,
  pubkey: string,
  key: GrantKey
): GrantRow | undefined =>
  rows
    .filter((r) => r.site === site && r.pubkey === pubkey && r.key === key)
    .sort((a, b) => b.at.localeCompare(a.at))[0];

/**
 * The verdict for one request whose group is `target`. `popupPrompts`: shared
 * sign-in, where any site may embed the signer, so sensitive questions go to the
 * popup.
 */
export function accessVerdict(
  target: GrantTarget,
  row: GrantRow | undefined,
  account: AccountContext,
  now: number,
  popupPrompts: boolean
): AccessVerdict {
  // (a) A site-only account's site: its owner holds the key anyway.
  if (account.kind === 'site-only' && account.own) return { action: 'sign' };
  // Chats and Marmot leak what other sites see, once another site uses the identity.
  const leaks = CROSS_SITE_GROUPS.has(target.group) && account.otherSites.length > 0;
  const question = (reconfirm: boolean): AccessVerdict => ({
    action: 'ask-group',
    popup: popupPrompts && (reconfirm || !account.own) && POPUP_GROUPS.has(target.group),
    reconfirm,
  });
  if (row) return rowVerdict(row, account.own && row.basis !== 'user' && leaks, question);
  if (ALLOWED_BY_DEFAULT.has(target.key)) return { action: 'sign' };
  // The own site's first week teaches what it uses, while nothing from elsewhere can leak.
  // Logins never learn (#288): each host is another service, not this site's data.
  const learning =
    account.own && now - account.ownSince < LEARNING_MS && !leaks && !isHostGroup(target.group);
  return learning ? { action: 'learn' } : question(false);
}

/**
 * A set grant. `switched`: (b) the own site's chats and Marmot were allowed
 * while no other site used the identity; now one does, so they ask once there.
 */
function rowVerdict(
  row: GrantRow,
  switched: boolean,
  question: (reconfirm: boolean) => AccessVerdict
): AccessVerdict {
  if (row.access === 'allow') return switched ? question(true) : { action: 'sign' };
  return row.access === 'deny' ? { action: 'refuse' } : { action: 'ask-request' };
}

/** Other sites that may read this identity's private chats ("Site A can also read these chats"). */
export const sitesWithChats = (
  rows: readonly GrantRow[],
  site: string,
  pubkey: string
): string[] => {
  const sites = new Set(
    rows.filter((r) => r.pubkey === pubkey && r.site !== site).map((r) => r.site)
  );
  return [...sites]
    .filter((s) => findGrant(rows, s, pubkey, 'chats:create')?.access === 'allow')
    .sort();
};

/** Sites other than `site` that use the identity, from the store's site rows. */
export const otherSitesOf = (sites: readonly SiteRow[], site: string, pubkey: string): string[] =>
  [
    ...new Set(sites.filter((r) => r.pubkey === pubkey && r.site !== site).map((r) => r.site)),
  ].sort();

/** The newest grant per key for one site and identity, known keys only, for Settings. */
export function grantsOf(
  rows: readonly GrantRow[],
  site: string,
  pubkey: string
): Map<GrantKey, GrantRow> {
  const out = new Map<GrantKey, GrantRow>();
  for (const r of rows) {
    if (r.site !== site || r.pubkey !== pubkey || !parseGrantKey(r.key)) continue;
    const had = out.get(r.key);
    if (!had || had.at < r.at) out.set(r.key, r);
  }
  return out;
}

/** Counts refusals in a row per site, identity and grant; an approval starts over. */
export function nextRefusals(count: number | undefined, refused: boolean): number {
  return refused ? (count ?? 0) + 1 : 0;
}

/**
 * How `pubkey` is signed in on `site` (#272). `grant`: the global account's
 * grant for the site, null for a site-only login, whose owner holds the key
 * anyway. A global grant that lacks the identity (a key that changed before
 * the grant, a stale cache) is global and not own, and may be used elsewhere:
 * it fails closed (#288).
 */
export function accountContext(
  grant: Pick<SiteGrant, 'identities'> | null,
  sites: readonly SiteRow[],
  site: string,
  pubkey: string,
  now: number
): AccountContext {
  if (!grant) return { kind: 'site-only', own: true, ownSince: 0, otherSites: [] };
  const identity = grant.identities.find((i) => i.pubkey === pubkey);
  if (!identity) return { kind: 'global', own: false, ownSince: now, otherSites: ['*'] };
  const siteRow = sites.find((r) => r.site === site && r.pubkey === pubkey);
  const others = otherSitesOf(sites, site, pubkey).map((s) => {
    try {
      return new URL(s).host;
    } catch {
      return s;
    }
  });
  const since = siteRow ? Date.parse(siteRow.since) : now;
  return {
    kind: 'global',
    own: identity.own === true || siteRow?.own === true,
    ownSince: Number.isFinite(since) ? since : now,
    otherSites: others.length > 0 ? others : identity.pairedElsewhere ? ['*'] : [],
  };
}

/** What `firstUseSince` reads from an Activity row. */
export interface ActivityFacts {
  readonly site: string;
  readonly pubkey: string;
  /** ISO date. */
  readonly at: string;
  readonly silent: boolean;
  readonly group: string | null;
}

/**
 * Whether a grant was first used without a question on this site after `seen`
 * (ISO date, '' for never): the avatar's dot (#272). Later uses of the same
 * grant don't count, so a busy site doesn't keep it lit.
 */
export function firstUseSince(
  activity: readonly ActivityFacts[],
  site: string,
  pubkey: string,
  seen: string
): boolean {
  const first = new Map<string, string>();
  for (const a of activity) {
    if (a.site !== site || a.pubkey !== pubkey || !a.silent || !a.group) continue;
    const had = first.get(a.group);
    if (had === undefined || a.at < had) first.set(a.group, a.at);
  }
  return [...first.values()].some((at) => at > seen);
}
