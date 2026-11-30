// "Publish again" on /restore (#146, #157): which of the backup's signed
// events to send, and where. A relay without a newer version accepts an old
// copy, so sending blindly can roll back a profile, follow list or relay list
// that lives on the user's own relays, or an Evolustr vault rotated since.
// So: read every relay first (the signer's and the identity's own NIP-65 write
// relays), skip what has a newer version anywhere, and send profiles, follows
// and relay lists only when ticked.

import type { Event, Filter } from 'nostr-tools';
import { isProtectedEvent } from '../vendor/evolustr/evolustr.js';
import { newestPerAddress } from './backupEvents';
import { LIST_D } from './listCopy';

export type ItemKind = 'profile' | 'follows' | 'relays' | 'vault' | 'counter' | 'list' | 'pointer';

/** Whether a newer version is on the relays: no, yes, or couldn't check. */
export type NewerState = 'none' | 'newer' | 'unknown';

export interface RepublishItem {
  readonly event: Event;
  readonly kind: ItemKind;
  /** Where it goes: the signer's relays, plus the identity's own write relays. */
  readonly relays: readonly string[];
}

const dOf = (e: Event) => e.tags.find((t) => t[0] === 'd')?.[1] ?? '';

export function itemKind(e: Event, pointer: boolean): ItemKind {
  if (pointer) return 'pointer';
  if (e.kind === 0) return 'profile';
  if (e.kind === 3) return 'follows';
  if (e.kind === 10002) return 'relays';
  if (isProtectedEvent({ kind: e.kind, tags: e.tags as string[][] })) return 'vault';
  return dOf(e) === LIST_D ? 'list' : 'counter';
}

/** The relays an identity writes to, from its NIP-65 list (kind 10002): wss only, at most 10. */
export function writeRelaysOf(events: readonly Event[]): Map<string, string[]> {
  const out = new Map<string, string[]>();
  for (const e of events) {
    if (e.kind !== 10002) continue;
    const urls = e.tags
      .filter(
        (t) => t[0] === 'r' && typeof t[1] === 'string' && (t[2] === undefined || t[2] === 'write')
      )
      .map((t) => (t[1] as string).trim())
      .filter((u) => /^wss:\/\/[^\s]+$/.test(u) && u.length <= 200);
    out.set(e.pubkey, [...new Set(urls)].slice(0, 10));
  }
  return out;
}

/** The address an event replaces (NIP-01): kind and author, plus `d` for addressable kinds. */
export function addressFilter(e: Event): Filter {
  const f: Filter = { kinds: [e.kind], authors: [e.pubkey] };
  return e.kind >= 30000 && e.kind < 40000 ? { ...f, '#d': [dOf(e)] } : f;
}

/** Every backed-up event with its kind and relays (pointers apart: they're opt-in when old). */
export function republishItems(
  kept: { readonly events: readonly Event[]; readonly pointers: readonly Event[] },
  signerRelays: readonly string[]
): RepublishItem[] {
  const own = writeRelaysOf(newestPerAddress(kept.events));
  const relaysFor = (e: Event, kind: ItemKind) =>
    kind === 'counter' || kind === 'list' || kind === 'pointer'
      ? [...signerRelays]
      : [...new Set([...signerRelays, ...(own.get(e.pubkey) ?? [])])];
  // Valid signatures only, the newest per address: a backup file can be edited.
  return [
    ...newestPerAddress(kept.events).map((event) => ({ event, pointer: false })),
    ...newestPerAddress(kept.pointers).map((event) => ({ event, pointer: true })),
  ].map(({ event, pointer }) => {
    const kind = itemKind(event, pointer);
    return { event, kind, relays: relaysFor(event, kind) };
  });
}

/** Whether `found` (everything at the event's address, from every relay) holds a newer version. */
export function newerState(e: Event, found: readonly Event[] | null): NewerState {
  if (found === null) return 'unknown';
  return found.some((x) => x.created_at > e.created_at) ? 'newer' : 'none';
}

/**
 * Ticked by default: the signer's own records and vaults (only they know these
 * addresses) when nothing newer exists; never profiles, follows and relay
 * lists (#157), and old link pointers only when asked (#146).
 */
export function tickedByDefault(
  kind: ItemKind,
  state: NewerState,
  freshPointers: boolean
): boolean {
  if (state !== 'none') return false;
  if (kind === 'profile' || kind === 'follows' || kind === 'relays') return false;
  return kind === 'pointer' ? freshPointers : true;
}

/** Reads each item's address from its relays (`query` waits for every relay), a few at a time. */
export async function checkItems(
  items: readonly RepublishItem[],
  query: (filter: Filter, relays: readonly string[]) => Promise<Event[] | null>,
  parallel = 4
): Promise<NewerState[]> {
  const states: NewerState[] = items.map(() => 'unknown');
  let next = 0;
  const worker = async () => {
    for (let i = next++; i < items.length; i = next++) {
      const item = items[i];
      if (!item) continue;
      const found = await query(addressFilter(item.event), item.relays).catch(() => null);
      states[i] = newerState(item.event, found);
    }
  };
  await Promise.all(Array.from({ length: Math.min(parallel, items.length) }, worker));
  return states;
}
