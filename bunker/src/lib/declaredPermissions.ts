// Declared permissions (#286): the groups an app says it needs, from the
// bridge's `permissions` option, asked once with the first group question
// (#285). Pure. The page only picks from the signer's own groups: the text is
// the signer's, every group can be unticked, and nothing is granted without
// the user's answer. Requests that always ask still ask.

import { type AccountContext, accessVerdict, type GrantRow } from './grantsModel';
import {
  type GrantTarget,
  type GroupId,
  groupOfKind,
  isHostGroup,
  levelTarget,
  POPUP_GROUPS,
} from './groups';
import { isList } from './trustRule';

/** At most this many entries are read: a page can't fill the screen. */
const MAX_ENTRIES = 20;

const GROUP_NAMES: ReadonlySet<string> = new Set<GroupId>([
  'posting',
  'lists',
  'chats',
  'marmot',
  'sync',
  'profile',
  'uploads',
]);

/**
 * The group of one entry: a group name (`chats`), or a NIP-46 permission
 * (`sign_event:13`, `nip44_decrypt`), so an app declares its needs the same
 * way for a bunker and for this signer. Host groups (logins) need a host and
 * ask per host: never declared. Unknown entries are ignored.
 */
export function groupOfPermission(entry: string): GroupId | null {
  const e = entry.trim().toLowerCase();
  if (GROUP_NAMES.has(e)) return e as GroupId;
  const kind = /^sign_event:(\d{1,5})$/.exec(e)?.[1];
  if (kind !== undefined) {
    const group = groupOfKind(Number(kind), isList);
    return group && !isHostGroup(group) ? group : null;
  }
  // Decrypting is what reading chats needs; other decrypts ask on their own anyway.
  if (e === 'nip44_decrypt' || e === 'nip04_decrypt') return 'chats';
  return null;
}

/** The `permissions` parameter (comma-separated) as Create-level targets, once each. */
export function parseDeclared(value: string | null): GrantTarget[] {
  if (!value) return [];
  const groups = value
    .split(',')
    .slice(0, MAX_ENTRIES)
    .map(groupOfPermission)
    .filter((g): g is GroupId => g !== null);
  return [...new Set(groups)].map((g) => levelTarget(g, 'create'));
}

/** A declared group to ask with the question on screen. */
export interface DeclaredQuestion {
  readonly target: GrantTarget;
  readonly popup: boolean;
  readonly reconfirm: boolean;
}

/**
 * The declared groups that join the question for `head` (#285, #286, #294):
 * every one still unset, not `head` itself. Also those a trusted site would
 * learn in its first week, so the question shows all the app asked for and
 * Settings show the answers. One that belongs in the popup moves the whole
 * question there (`popup`), as a popup question joining a widget's does.
 */
export function declaredToAsk(
  declared: readonly GrantTarget[],
  head: { readonly key: string },
  f: {
    readonly account: AccountContext;
    readonly row: (target: GrantTarget) => GrantRow | undefined;
    readonly now: number;
    /** Shared sign-in: sensitive questions go to the popup. */
    readonly popupPrompts: boolean;
  }
): DeclaredQuestion[] {
  return declared.flatMap((target) => {
    if (target.key === head.key) return [];
    const verdict = accessVerdict(target, f.row(target), f.account, f.now, f.popupPrompts);
    if (verdict.action === 'learn') return [{ target, popup: false, reconfirm: false }];
    if (verdict.action !== 'ask-group') return [];
    const sensitive = f.popupPrompts && !f.account.own && POPUP_GROUPS.has(target.group);
    return [{ target, popup: verdict.popup || sensitive, reconfirm: verdict.reconfirm }];
  });
}
