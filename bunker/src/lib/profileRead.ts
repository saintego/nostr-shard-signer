// Reading an identity's profile (kind 0) where it lives (#170): the default
// relays plus the identity's own NIP-65 write relays (kind 10002). A profile
// made in another app may be only on that app's relays.

import { type Filter, SimplePool } from 'nostr-tools';
import type { UserProfile } from '../types';
import { newestProfile } from './nostr';
import { SIGNER_RELAYS } from './relayPublish';

interface RelayEvent {
  readonly created_at: number;
  readonly content: string;
  readonly tags: readonly (readonly string[])[];
}

/** Asks `relays` for `filter`; an empty list when they don't answer. */
export type Query = (relays: readonly string[], filter: Filter) => Promise<RelayEvent[]>;

const QUERY_WAIT_MS = 5000;
/** At most this many of the identity's own relays are asked. */
const MAX_OWN_RELAYS = 10;

const poolQuery: Query = async (relays, filter) => {
  const pool = new SimplePool();
  try {
    return await pool.querySync([...relays], filter, { maxWait: QUERY_WAIT_MS });
  } catch {
    return [];
  } finally {
    pool.close([...relays]);
  }
};

/** The write relays of the newest relay list (NIP-65): wss only, at most 10. */
export function writeRelays(lists: readonly RelayEvent[]): string[] {
  const newest = [...lists].sort((a, b) => b.created_at - a.created_at)[0];
  const urls = (newest?.tags ?? [])
    .filter((t) => t[0] === 'r' && t[2] !== 'read')
    .map((t) => (t[1] ?? '').trim())
    .filter((u) => u.startsWith('wss://'));
  return [...new Set(urls)].slice(0, MAX_OWN_RELAYS);
}

/** The identity's relay list (kind 10002), from the given relays and the signer's. */
const relayLists = (pubkey: string, relays: readonly string[], query: Query) =>
  query([...new Set([...relays, ...SIGNER_RELAYS])], { kinds: [10002], authors: [pubkey] });

/**
 * Where a profile edit goes (#170): the given relays and the identity's own
 * write relays, so apps that follow its relay list see the edit, and the next
 * edit made from those relays doesn't bring the old profile back.
 */
export async function profileRelays(
  pubkey: string,
  relays: readonly string[],
  query: Query = poolQuery
): Promise<string[]> {
  return [...new Set([...relays, ...writeRelays(await relayLists(pubkey, relays, query))])];
}

/**
 * The identity's newest profile: the default relays and its relay list are
 * asked at once, then its own write relays the defaults don't cover.
 */
export async function readProfile(
  pubkey: string,
  relays: readonly string[],
  query: Query = poolQuery
): Promise<UserProfile | null> {
  const profileFilter: Filter = { kinds: [0], authors: [pubkey] };
  const [onDefaults, lists] = await Promise.all([
    query(relays, profileFilter),
    relayLists(pubkey, relays, query),
  ]);
  const own = writeRelays(lists).filter((u) => !relays.includes(u));
  const onOwn = own.length ? await query(own, profileFilter) : [];
  return newestProfile([...onDefaults, ...onOwn]);
}
