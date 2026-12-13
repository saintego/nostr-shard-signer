// The per-site cache (#73 D6, #81): what the global sign-in handed this site's
// iframe (the store key and the identities' keys), sealed with the device
// secret, so the next visit needs no global sign-in. Sign out deletes it.
//
// - Shared-sign-in sites: one cache per site; it expires CACHE_LIFETIME_MS
//   after the global sign-in that made it.
// - Sites with their own clientId: one cache per site login (keyed by a hash
//   of its pubkey, D5), so two people on one browser each have their own.
//   Rule (B), after C16: the device secret alone opens it for 7 days after the
//   last site sign-in; after that, a site sign-in opens it again. No 30-day
//   global re-sign-in there. It also keeps this site's signed marker (D7).

import { openWithDevice, sealWithDevice } from './deviceSecret';
import { withinWindow } from './siteAccount';
import { parseSiteGrant, type SiteGrant } from './siteGrant';

/** Shared-sign-in sites: 30 days (open question 1 of #73). */
export const CACHE_LIFETIME_MS = 30 * 24 * 60 * 60 * 1000;
/** At most this many independent global accounts cached on one site (#307). */
export const MAX_SITE_ACCOUNTS = 8;

/** Which cache: the shared-sign-in site's, or one site login's (own clientId). */
export type CacheSlot =
  | { readonly kind: 'shared' }
  | { readonly kind: 'site'; readonly loginHash: string };

export const SHARED_SLOT: CacheSlot = { kind: 'shared' };

const storageKey = (slot: CacheSlot) =>
  slot.kind === 'shared' ? 'nss_site_cache' : `nss_site_cache:${slot.loginHash}`;

/** What the iframe keeps for this site: the grant (#84: several identities) and its dates. */
export interface SiteCache extends SiteGrant {
  /** When the global sign-in made it (ms). */
  readonly createdAt: number;
  /** Own-clientId sites: the last site sign-in (ms), for rule (B). */
  readonly lastSiteSignIn?: number;
  /** Own-clientId sites: this site's signed marker (JSON), re-sent at each sign-in (D7). */
  readonly marker?: string;
}

/** Several independent global accounts cached on one shared-sign-in site (#307). */
export interface SiteCacheBook {
  readonly version: 2;
  /** storeKey of the account currently in use. */
  readonly activeStoreKey: string;
  readonly accounts: readonly SiteCache[];
}

const toB64 = (b: Uint8Array) => btoa(String.fromCharCode(...b));
const fromB64 = (s: string) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

/** A cache read back from storage, checked field by field. */
export function parseSiteCache(value: unknown): SiteCache | null {
  const grant = parseSiteGrant(value);
  const v = value as { createdAt?: unknown; lastSiteSignIn?: unknown; marker?: unknown } | null;
  if (!grant || typeof v?.createdAt !== 'number') return null;
  return {
    ...grant,
    createdAt: v.createdAt,
    ...(typeof v.lastSiteSignIn === 'number' ? { lastSiteSignIn: v.lastSiteSignIn } : {}),
    ...(typeof v.marker === 'string' ? { marker: v.marker } : {}),
  };
}

/**
 * A multi-account cache book read back from storage, or a legacy single-account
 * cache promoted to a 1-account book.
 */
export function parseSiteCacheBook(value: unknown): SiteCacheBook | null {
  const v = value as { version?: unknown; activeStoreKey?: unknown; accounts?: unknown } | null;
  if (v && v.version === 2 && typeof v.activeStoreKey === 'string' && Array.isArray(v.accounts)) {
    if (v.accounts.length === 0 || v.accounts.length > MAX_SITE_ACCOUNTS) return null;
    const parsed = v.accounts.map(parseSiteCache);
    if (parsed.some((a) => a === null)) return null;
    const accounts = parsed as SiteCache[];
    if (new Set(accounts.map((a) => a.storeKey)).size !== accounts.length) return null;
    const activeStoreKey = accounts.some((a) => a.storeKey === v.activeStoreKey)
      ? v.activeStoreKey
      : (accounts[0] as SiteCache).storeKey;
    return { version: 2, activeStoreKey, accounts };
  }
  const single = parseSiteCache(value);
  if (!single) return null;
  return { version: 2, activeStoreKey: single.storeKey, accounts: [single] };
}

/** The active account's cache in a book. */
export const activeAccountCache = (book: SiteCacheBook): SiteCache =>
  book.accounts.find((a) => a.storeKey === book.activeStoreKey) ?? (book.accounts[0] as SiteCache);

/** Shared sites: past its lifetime (or dated in the future): deleted. */
export const isExpired = (cache: SiteCache, now: number) =>
  now - cache.createdAt > CACHE_LIFETIME_MS || cache.createdAt > now + 60_000;

/**
 * Whether the cache opens now. Shared sites: within its lifetime. Own-clientId
 * sites: with a site sign-in just made, or within (B)'s window without one.
 */
export function opens(
  cache: SiteCache,
  slot: CacheSlot,
  now: number,
  siteSignedIn: boolean
): boolean {
  if (slot.kind === 'shared') return !isExpired(cache, now);
  return siteSignedIn || withinWindow(cache.lastSiteSignIn ?? cache.createdAt, now);
}

export async function saveSiteCache(
  cache: SiteCache,
  slot: CacheSlot = SHARED_SLOT
): Promise<void> {
  const sealed = await sealWithDevice(new TextEncoder().encode(JSON.stringify(cache)));
  localStorage.setItem(storageKey(slot), toB64(sealed));
}

export async function saveSiteCacheBook(
  book: SiteCacheBook,
  slot: CacheSlot = SHARED_SLOT
): Promise<void> {
  const sealed = await sealWithDevice(new TextEncoder().encode(JSON.stringify(book)));
  localStorage.setItem(storageKey(slot), toB64(sealed));
}

/** Reads and decrypts the raw book in `slot`, without pruning or deleting. */
async function readRawBook(slot: CacheSlot): Promise<SiteCacheBook | null> {
  let stored: string | null = null;
  try {
    stored = localStorage.getItem(storageKey(slot));
  } catch {
    return null;
  }
  if (!stored) return null;
  const plain = await openWithDevice(fromB64(stored));
  if (!plain) return null;
  try {
    return parseSiteCacheBook(JSON.parse(new TextDecoder().decode(plain)));
  } catch {
    return null;
  }
}

/**
 * All open cached accounts in `slot`, pruning expired shared-site entries.
 * Returns null if none are open (deleting expired/unreadable shared caches).
 */
export async function loadSiteCacheBook(
  slot: CacheSlot = SHARED_SLOT,
  options: { readonly now?: number; readonly siteSignedIn?: boolean } = {}
): Promise<SiteCacheBook | null> {
  const now = options.now ?? Date.now();
  const book = await readRawBook(slot);
  if (!book) {
    if (slot.kind === 'shared' && hasSiteCache(slot)) deleteSiteCache(slot);
    return null;
  }
  const siteSignedIn = options.siteSignedIn ?? false;
  const valid = book.accounts.filter((a) => opens(a, slot, now, siteSignedIn));
  if (valid.length === 0) {
    if (slot.kind === 'shared') deleteSiteCache(slot);
    return null;
  }
  const activeStoreKey = valid.some((a) => a.storeKey === book.activeStoreKey)
    ? book.activeStoreKey
    : (valid[0] as SiteCache).storeKey;
  const pruned: SiteCacheBook = { version: 2, activeStoreKey, accounts: valid };
  if (slot.kind === 'shared' && valid.length !== book.accounts.length) {
    await saveSiteCacheBook(pruned, slot);
  }
  return pruned;
}

/**
 * Adds or updates `cache` (keyed by `storeKey`) in `slot`'s book and makes it
 * active. On a shared site, keeps other independent accounts alongside it (#307).
 */
export async function upsertSiteCache(
  cache: SiteCache,
  slot: CacheSlot = SHARED_SLOT,
  now = Date.now()
): Promise<SiteCacheBook> {
  const existing = slot.kind === 'shared' ? await loadSiteCacheBook(slot, { now }) : null;
  const others = (existing?.accounts ?? []).filter((a) => a.storeKey !== cache.storeKey);
  const accounts = [...others, cache].slice(-MAX_SITE_ACCOUNTS);
  const book: SiteCacheBook = { version: 2, activeStoreKey: cache.storeKey, accounts };
  await saveSiteCacheBook(book, slot);
  return book;
}

/**
 * Switches the active account (by `storeKey`) and active identity (`pubkey`) in
 * `slot`'s book. Returns the updated book, or null if not found.
 */
export async function switchSiteCacheAccount(
  storeKey: string,
  pubkey: string,
  slot: CacheSlot = SHARED_SLOT
): Promise<SiteCacheBook | null> {
  const book = await loadSiteCacheBook(slot, { siteSignedIn: true });
  if (!book) return null;
  const target = book.accounts.find((a) => a.storeKey === storeKey);
  if (!target?.identities.some((i) => i.pubkey === pubkey)) return null;
  const updated: SiteCacheBook = {
    version: 2,
    activeStoreKey: storeKey,
    accounts: book.accounts.map((a) => (a.storeKey === storeKey ? { ...a, active: pubkey } : a)),
  };
  await saveSiteCacheBook(updated, slot);
  return updated;
}

/**
 * Removes one account (`storeKey`) from `slot`'s book (#307). Returns the
 * remaining book (with a new active account if needed), or null if none remain.
 */
export async function removeSiteCacheAccount(
  storeKey: string,
  slot: CacheSlot = SHARED_SLOT
): Promise<SiteCacheBook | null> {
  const book = await loadSiteCacheBook(slot, { siteSignedIn: true });
  if (!book) {
    deleteSiteCache(slot);
    return null;
  }
  const remaining = book.accounts.filter((a) => a.storeKey !== storeKey);
  if (remaining.length === 0) {
    deleteSiteCache(slot);
    return null;
  }
  const activeStoreKey = remaining.some((a) => a.storeKey === book.activeStoreKey)
    ? book.activeStoreKey
    : (remaining[0] as SiteCache).storeKey;
  const updated: SiteCacheBook = { version: 2, activeStoreKey, accounts: remaining };
  await saveSiteCacheBook(updated, slot);
  return updated;
}

/**
 * The cache in `slot` if it opens now, else null. A shared site's expired or
 * unreadable cache is deleted; an own-clientId site's cache outside (B)'s
 * window is kept for the next site sign-in.
 */
export async function loadSiteCache(
  slot: CacheSlot = SHARED_SLOT,
  options: { readonly now?: number; readonly siteSignedIn?: boolean } = {}
): Promise<SiteCache | null> {
  const book = await loadSiteCacheBook(slot, options);
  return book ? activeAccountCache(book) : null;
}

/** Whether a cache is kept for `slot` (without opening it). */
export function hasSiteCache(slot: CacheSlot): boolean {
  try {
    return localStorage.getItem(storageKey(slot)) !== null;
  } catch {
    return false;
  }
}

/** Sign out on this site. */
export function deleteSiteCache(slot: CacheSlot = SHARED_SLOT): void {
  try {
    localStorage.removeItem(storageKey(slot));
  } catch {
    // storage blocked: nothing was kept
  }
}
