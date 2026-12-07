// A group's parts (#295): the kinds and actions Settings shows when a group is
// unpacked, each with its own Allow / Ask / Deny on top of the group's. Pure.
//
// A grant for a part is `group:level:part`; a request looks at its part's
// grant first, then its level's (`group:level`, what a group question sets),
// then the defaults. Each group's parts cover all its requests, so setting
// every part says what each request does.

import { ALLOWED_BY_DEFAULT, type GrantRow } from './grantsModel';
import type { Access, GrantKey, GrantTarget, GroupId, HostGroup, Level } from './groups';

/** Groups with parts: all but the logins, which are granted per host. */
export type PartGroup = Exclude<GroupId, HostGroup>;

export interface Part {
  readonly part: string;
  /** The levels this part has requests for. */
  readonly levels: readonly Level[];
}

const both: readonly Level[] = ['create', 'replace'];
const create: readonly Level[] = ['create'];

/** Each group's parts, in the order Settings shows them. */
export const PARTS: Record<PartGroup, readonly Part[]> = {
  posting: [
    { part: '1', levels: create },
    { part: '6', levels: create },
    { part: '7', levels: create },
    { part: '1111', levels: create },
    { part: '30023', levels: both },
    { part: '30818', levels: both },
    { part: '31922', levels: both },
    { part: '5', levels: ['replace'] },
  ],
  lists: [
    { part: 'bookmarks', levels: both },
    { part: 'appdata', levels: both },
    { part: 'other', levels: both },
  ],
  chats: [
    { part: 'send', levels: create },
    { part: 'read', levels: create },
    { part: '10050', levels: create },
  ],
  marmot: [
    { part: '450', levels: create },
    { part: 'keys', levels: create },
    { part: '10051', levels: create },
  ],
  sync: [
    { part: 'write', levels: create },
    { part: 'read', levels: create },
  ],
  profile: [
    { part: '0', levels: both },
    { part: '3', levels: both },
    { part: '10002', levels: create },
  ],
  uploads: [
    { part: 'upload', levels: create },
    { part: 'delete', levels: ['replace'] },
  ],
};

/** The levels a group has requests for. */
export const levelsOf = (group: PartGroup): Level[] =>
  (['create', 'replace'] as const).filter((l) => PARTS[group].some((p) => p.levels.includes(l)));

const isPartGroup = (g: GroupId): g is PartGroup => g in PARTS;

/** Whether `part` is one of the group's parts (stored keys are checked with it). */
export const isPart = (group: GroupId, part: string): boolean =>
  isPartGroup(group) && PARTS[group].some((p) => p.part === part);

/** Kinds that share a part with another, or have a named one. */
const KIND_PARTS: Readonly<Record<string, string>> = {
  'posting:16': '6',
  'posting:31923': '31922',
  'posting:31925': '31922',
  'lists:10003': 'bookmarks',
  'lists:30003': 'bookmarks',
  'lists:30078': 'appdata',
  'chats:13': 'send',
  'chats:10050': '10050',
  'marmot:443': 'keys',
  'marmot:30443': 'keys',
};

/** The part of a signed event in its group, at `level`. Decrypts are `read` (groupRule.ts). */
export function partOfKind(group: GroupId, kind: number, level: Level): string | undefined {
  // Blossom (24242) and NIP-98 to media hosts (27235).
  if (group === 'uploads') return level === 'replace' ? 'delete' : 'upload';
  if (group === 'sync') return 'write'; // its vault
  const part = KIND_PARTS[`${group}:${kind}`] ?? (group === 'lists' ? 'other' : String(kind));
  return isPart(group, part) ? part : undefined;
}

/** The grant key for a target's part, if it has one. */
export const partKey = (target: GrantTarget): GrantKey | undefined =>
  target.part ? `${target.key}:${target.part}` : undefined;

// ── What Settings shows ───────────────────────────────────────────────────────

/** A setting as Settings shows it: `unset` is "Not set". */
export type Shown = Access | 'unset';

/** Allowed, but unused this long: back to Not set (#295). Ask and Deny stay. */
export const UNUSED_MS = 90 * 24 * 60 * 60 * 1000;
/** How often a used Allow is dated again, so it doesn't expire while in use. */
export const TOUCH_MS = 7 * 24 * 60 * 60 * 1000;

/** Whether an Allow has gone unused so long that it counts as not set. Undated rows don't expire. */
export const isStale = (row: Pick<GrantRow, 'access' | 'at'>, now: number): boolean =>
  row.access === 'allow' && now - Date.parse(row.at) > UNUSED_MS;

/** Whether a used Allow should be dated again. */
export const needsTouch = (row: Pick<GrantRow, 'access' | 'at'>, now: number): boolean =>
  row.access === 'allow' && now - Date.parse(row.at) > TOUCH_MS;

/** The row that decides for a target: its part's, else its level's; stale ones don't count. */
export function decidingRow(
  target: GrantTarget,
  row: (key: GrantKey) => GrantRow | undefined,
  now: number
): GrantRow | undefined {
  const fresh = (r: GrantRow | undefined) => (r && !isStale(r, now) ? r : undefined);
  const key = partKey(target);
  return (key ? fresh(row(key)) : undefined) ?? fresh(row(target.key));
}

type Rows = ReadonlyMap<GrantKey, GrantRow>;

/** A part's setting: its own grant, else its level's, else the default. */
export function partState(rows: Rows, group: PartGroup, level: Level, part: string, now: number) {
  const key = `${group}:${level}`;
  const row = decidingRow({ key, group, level, part }, (k) => rows.get(k), now);
  if (row) return row.access;
  return ALLOWED_BY_DEFAULT.has(key) ? 'allow' : 'unset';
}

/** The settings of a group's parts at `level` (or all levels), or `mixed` when they differ. */
export function groupState(
  rows: Rows,
  group: PartGroup,
  now: number,
  level?: Level
): Shown | 'mixed' {
  const states = new Set(
    PARTS[group].flatMap((p) =>
      p.levels
        .filter((l) => level === undefined || l === level)
        .map((l) => partState(rows, group, l, p.part, now))
    )
  );
  return states.size === 1 ? ([...states][0] as Shown) : 'mixed';
}

/** Whether a part has a setting of its own, apart from its level's. */
export const hasOwn = (rows: Rows, group: PartGroup, level: Level, part: string, now: number) => {
  const row = rows.get(`${group}:${level}:${part}`);
  return !!row && !isStale(row, now);
};
