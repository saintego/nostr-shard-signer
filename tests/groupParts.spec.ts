// A group's parts (#295): each kind or action of a group can be set on its own,
// on top of the group's setting; Settings shows a group as Mixed when they differ.
import { expect, test } from '@playwright/test';
import { eventVerdict } from '../bunker/src/lib/groupRule';
import {
  decidingRow,
  groupState,
  isStale,
  needsTouch,
  PARTS,
  partOfKind,
  partState,
  UNUSED_MS,
} from '../bunker/src/lib/groupParts';
import type { GrantRow } from '../bunker/src/lib/grantsModel';
import { type Access, levelTarget, parseGrantKey } from '../bunker/src/lib/groups';

const NOW = Date.parse('2026-12-01T00:00:00Z');
const row = (key: string, access: Access, at = new Date(NOW).toISOString()): GrantRow => ({
  site: 'https://a.example',
  pubkey: 'p',
  key,
  access,
  basis: 'user',
  at,
});
const rowsOf = (...rows: GrantRow[]) => new Map(rows.map((r) => [r.key, r]));

test('every request of a group lands in one of its parts', () => {
  expect(partOfKind('posting', 1, 'create')).toBe('1');
  expect(partOfKind('posting', 16, 'create')).toBe('6');
  expect(partOfKind('posting', 31925, 'replace')).toBe('31922');
  expect(partOfKind('posting', 5, 'replace')).toBe('5');
  expect(partOfKind('lists', 30003, 'create')).toBe('bookmarks');
  expect(partOfKind('lists', 30078, 'replace')).toBe('appdata');
  expect(partOfKind('lists', 10001, 'create')).toBe('other');
  expect(partOfKind('chats', 13, 'create')).toBe('send');
  expect(partOfKind('marmot', 30443, 'create')).toBe('keys');
  expect(partOfKind('uploads', 24242, 'replace')).toBe('delete');
  expect(partOfKind('uploads', 27235, 'create')).toBe('upload');
  // The rule hands the part on with the group and level.
  const v = eventVerdict({
    evt: { kind: 7, created_at: 1, tags: [], content: '+' },
    trust: { action: 'sign' },
    current: null,
    isProtected: false,
    removes: false,
    own: false,
  });
  expect(v).toEqual({
    action: 'grant',
    target: { ...levelTarget('posting', 'create'), part: '7' },
  });
});

test('a part’s own setting comes first, then its group’s', () => {
  const target = { ...levelTarget('posting', 'create'), part: '7' };
  const rows = rowsOf(row('posting:create', 'allow'), row('posting:create:7', 'deny'));
  expect(decidingRow(target, (k) => rows.get(k), NOW)?.access).toBe('deny');
  const notes = { ...target, part: '1' };
  expect(decidingRow(notes, (k) => rows.get(k), NOW)?.access).toBe('allow');
  // Part keys are stored keys Settings reads back; host groups have none.
  expect(parseGrantKey('posting:create:7')).toEqual(target);
  expect(parseGrantKey('relayLogin:create:x')).toBeNull();
  expect(parseGrantKey('posting:create:7:x')).toBeNull();
});

test('an Allow unused for months is Not set again; Ask and Deny stay', () => {
  const old = new Date(NOW - UNUSED_MS - 1).toISOString();
  expect(isStale(row('chats:create', 'allow', old), NOW)).toBe(true);
  expect(isStale(row('chats:create', 'deny', old), NOW)).toBe(false);
  expect(isStale(row('chats:create', 'allow', ''), NOW)).toBe(false); // older choices carried over
  const chats = levelTarget('chats', 'create');
  expect(decidingRow(chats, () => row('chats:create', 'allow', old), NOW)).toBeUndefined();
  // In use, it's dated again weekly.
  expect(
    needsTouch(row('chats:create', 'allow', new Date(NOW - 8 * 864e5).toISOString()), NOW)
  ).toBe(true);
  expect(needsTouch(row('chats:create', 'allow'), NOW)).toBe(false);
});

test('Settings: a group shows one setting, or Mixed when its kinds differ', () => {
  expect(groupState(new Map(), 'chats', NOW)).toBe('unset');
  expect(groupState(rowsOf(row('chats:create', 'allow')), 'chats', NOW)).toBe('allow');
  const mixed = rowsOf(row('chats:create', 'allow'), row('chats:create:read', 'ask'));
  expect(groupState(mixed, 'chats', NOW)).toBe('mixed');
  expect(partState(mixed, 'chats', 'create', 'send', NOW)).toBe('allow');
  expect(partState(mixed, 'chats', 'create', 'read', NOW)).toBe('ask');
  // Posting is allowed by default for new posts; changes and deletions aren't set.
  expect(groupState(new Map(), 'posting', NOW, 'create')).toBe('allow');
  expect(groupState(new Map(), 'posting', NOW, 'replace')).toBe('unset');
  // Both levels set: one setting.
  const lists = rowsOf(row('lists:create', 'deny'), row('lists:replace', 'deny'));
  expect(groupState(lists, 'lists', NOW)).toBe('deny');
  // Every group has parts, each with at least one level.
  for (const parts of Object.values(PARTS))
    for (const p of parts) expect(p.levels.length).toBeGreaterThan(0);
});
