// Permission groups (#272): the signer sorts requests by what they're for, and
// the user decides per group instead of per kind of event. No new API: apps keep
// using NIP-07; the signer recognizes what a request does. Pure.
//
// Each group has two levels: Create (new events, and replaceable data where none
// exists yet) and Replace or delete (changing what's there). Relay logins and
// logins to other web services are granted per host instead.

/** The groups, in the order Settings shows them. */
export const GROUP_IDS = [
  'posting',
  'lists',
  'chats',
  'marmot',
  'sync',
  'profile',
  'uploads',
  'relayLogin',
  'webLogin',
] as const;
export type GroupId = (typeof GROUP_IDS)[number];

export type Level = 'create' | 'replace';
export type Access = 'allow' | 'ask' | 'deny';

/** Groups granted per host: a relay login or an HTTP login opens one service. */
export type HostGroup = 'relayLogin' | 'webLogin';
const HOST_GROUPS: ReadonlySet<string> = new Set<HostGroup>(['relayLogin', 'webLogin']);
export const isHostGroup = (g: GroupId): g is HostGroup => HOST_GROUPS.has(g);

/** What a grant is about: `group:level`, or `group@host` for logins. */
export type GrantKey = string;

export interface GrantTarget {
  readonly key: GrantKey;
  readonly group: GroupId;
  readonly level: Level;
  /** Logins: the host they open. */
  readonly host?: string;
  /**
   * The request's part of the group (#295, groupParts.ts): a kind or an action
   * such as `read`. Not in `key`: questions and answers are per group and level.
   */
  readonly part?: string;
}

export const levelTarget = (group: GroupId, level: Level): GrantTarget => ({
  key: `${group}:${level}`,
  group,
  level,
});

export const hostTarget = (group: HostGroup, host: string): GrantTarget => ({
  key: `${group}@${host.toLowerCase()}`,
  group,
  level: 'create',
  host: host.toLowerCase(),
});

/** The target a stored key names, or null for a key this version doesn't know. A part's key names its part. */
export function parseGrantKey(key: string): GrantTarget | null {
  const at = key.indexOf('@');
  if (at > 0) {
    const group = key.slice(0, at);
    const host = key.slice(at + 1);
    return HOST_GROUPS.has(group) && /^[a-z0-9.:[\]-]{1,253}$/.test(host)
      ? hostTarget(group as HostGroup, host)
      : null;
  }
  const [group, level, part, ...rest] = key.split(':');
  if (rest.length > 0 || (part !== undefined && !/^[a-z0-9]{1,16}$/.test(part))) return null;
  if (!(GROUP_IDS as readonly string[]).includes(group ?? '')) return null;
  if (level !== 'create' && level !== 'replace') return null;
  if (part !== undefined && HOST_GROUPS.has(group ?? '')) return null;
  const target = levelTarget(group as GroupId, level);
  return part === undefined ? target : { ...target, part };
}

/** Notes, reposts, reactions, comments, long-form posts, wiki pages, calendar events. */
export const POSTING_KINDS: ReadonlySet<number> = new Set([
  1, 6, 7, 16, 1111, 30023, 30818, 31922, 31923, 31925,
]);
/** Lists that decide where things go: notes (10002), private messages (10050), key packages (10051). */
export const REDIRECT_KINDS: ReadonlySet<number> = new Set([10002, 10050, 10051]);
/** Marmot (MLS chats): this device's key and key packages. */
const MARMOT_KINDS: ReadonlySet<number> = new Set([450, 443, 30443, 10051]);
const PROFILE_KINDS: ReadonlySet<number> = new Set([0, 3, 10002]);
const SEAL = 13;
const DELETION = 5;
export const RELAY_LOGIN = 22242;
export const BLOSSOM_AUTH = 24242;
export const HTTP_AUTH = 27235;
const APP_DATA = 30078;

/**
 * The group of an event kind; null when the signer doesn't know what the kind
 * is for (it keeps today's per-kind question). `isList` is NIP-51's lists.
 */
export function groupOfKind(kind: number, isList: (k: number) => boolean): GroupId | null {
  if (kind === SEAL || kind === 10050) return 'chats';
  if (MARMOT_KINDS.has(kind)) return 'marmot';
  if (PROFILE_KINDS.has(kind)) return 'profile';
  if (POSTING_KINDS.has(kind) || kind === DELETION) return 'posting';
  if (kind === APP_DATA || isList(kind)) return 'lists';
  if (kind === RELAY_LOGIN) return 'relayLogin';
  if (kind === BLOSSOM_AUTH || kind === HTTP_AUTH) return 'uploads';
  return null;
}

/**
 * Groups whose first question on a site that isn't the account's own goes to
 * the signer's popup (#272 section 4, B): their grant reads what other sites
 * wrote (chats), joins groups as the user (Marmot), or hands out an app key.
 */
export const POPUP_GROUPS: ReadonlySet<GroupId> = new Set(['chats', 'marmot', 'sync']);

/**
 * Groups that leak what the user does elsewhere: on the own site of a global
 * account, their Allow is asked again once another site uses the identity.
 */
export const CROSS_SITE_GROUPS: ReadonlySet<GroupId> = new Set(['chats', 'marmot']);

/** A Blossom auth's action (its `t` tag): delete is the Replace or delete level. */
export const blossomLevel = (tags: readonly (readonly string[])[]): Level =>
  tags.some((t) => t[0] === 't' && t[1] === 'delete') ? 'replace' : 'create';

/** The host of a URL, lowercased; undefined when it isn't one. */
export function hostOfUrl(url: string | undefined, schemes: readonly string[]): string | undefined {
  try {
    const u = new URL(url ?? '');
    return schemes.includes(u.protocol) && u.hostname ? u.hostname.toLowerCase() : undefined;
  } catch {
    return undefined;
  }
}
