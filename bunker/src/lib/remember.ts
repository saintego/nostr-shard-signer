// "Don't ask again" in a prompt (#257): the user lets one site sign one kind of
// event, or read and send private chats (chatAccess.ts), as one identity.
//
// A remembered kind is only added to the kinds the site may sign without asking
// (approval.ts). The trust rule still decides, so data the site would replace,
// deletions and the like ask as before.

import { setChatsAllowed } from './chatAccess';
import { type AskReason, isAddressable, isReplaceable, SENSITIVE_LISTS } from './trustRule';

/** What "don't ask again" would cover, and whether it starts ticked. */
export interface RememberRequest {
  readonly pubkey: string;
  /** Private chats, or events of this kind. */
  readonly what: 'chats' | number;
  readonly preselected: boolean;
}

/**
 * Seals belong to the chat permission; a zap request can start a payment; group
 * moderation (NIP-29) can remove people and messages.
 */
const isNeverRemembered = (kind: number) =>
  kind === 13 || kind === 9734 || (kind >= 9000 && kind <= 9020);

const replaces = (kind: number) => isReplaceable(kind) || isAddressable(kind);

/**
 * The "don't ask again" of a prompt to sign, if ticking it would help: the
 * request asks only because its kind isn't allowed on this site yet. `strict`:
 * it starts unticked.
 */
export function kindRequest(
  params: string[],
  reason: AskReason,
  user: { readonly pubkey: string; readonly usedElsewhere: boolean; readonly strict: boolean }
): RememberRequest | undefined {
  if (reason !== 'not-allowlisted') return undefined;
  try {
    const { kind } = JSON.parse(params[0] ?? '') as { kind?: unknown };
    if (typeof kind !== 'number' || !Number.isInteger(kind) || isNeverRemembered(kind))
      return undefined;
    // The trust rule keeps asking for these.
    if (SENSITIVE_LISTS.has(kind) || (user.usedElsewhere && replaces(kind))) return undefined;
    return { pubkey: user.pubkey, what: kind, preselected: !user.strict };
  } catch {
    return undefined; // not an event
  }
}

const storageKey = (origin: string, pubkey: string) => `nss_remembered_kinds:${origin}:${pubkey}`;

/** The kinds the user ticked "don't ask again" for, on this site as this identity. */
export function loadRememberedKinds(origin: string, pubkey: string): ReadonlySet<number> {
  try {
    const kinds = JSON.parse(localStorage.getItem(storageKey(origin, pubkey)) ?? '[]') as unknown;
    return new Set(Array.isArray(kinds) ? kinds.filter((k) => typeof k === 'number') : []);
  } catch {
    return new Set();
  }
}

export function saveRememberedKinds(
  origin: string,
  pubkey: string,
  kinds: ReadonlySet<number>
): void {
  try {
    if (kinds.size > 0)
      localStorage.setItem(storageKey(origin, pubkey), JSON.stringify([...kinds]));
    else localStorage.removeItem(storageKey(origin, pubkey));
  } catch {
    // storage blocked: the next request asks again
  }
}

interface Waiting {
  readonly remember?: RememberRequest;
  readonly resolve: () => void;
}

/**
 * Approves the request at the head of the queue. With `always`, requests like it
 * don't ask from now on, and those already waiting go through too, except
 * replacements, which the trust rule hasn't checked yet. Returns what still waits.
 */
export function approveHead<T extends Waiting>(
  queue: readonly T[],
  origin: string,
  always: boolean
): T[] {
  const [head, ...rest] = queue;
  head?.resolve();
  const request = head?.remember;
  if (!always || !request) return rest;
  const { pubkey, what } = request;
  if (what === 'chats') setChatsAllowed(origin, pubkey, true);
  else saveRememberedKinds(origin, pubkey, new Set([...loadRememberedKinds(origin, pubkey), what]));
  if (what !== 'chats' && replaces(what)) return rest;
  const isAlike = (item: T) => item.remember?.pubkey === pubkey && item.remember.what === what;
  for (const item of rest.filter(isAlike)) item.resolve();
  return rest.filter((item) => !isAlike(item));
}
