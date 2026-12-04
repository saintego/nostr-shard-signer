// Shared mode (#29, #48): pages that pass no clientId get Google/Apple/X
// sign-in through this signer's own Web3Auth project. Every such site gives
// the same account the same npub. Free while donations cover the Web3Auth
// bill; may be limited per site or become paid (#32–#35).
//
// The project's Web3Auth allowlist must list only the signer's origin(s), never
// a site's: any allowlisted origin can run Web3Auth with this clientId and get
// every shared-mode user's key.

import { HOSTED_SIGNER_ORIGINS } from './signerKey';

/**
 * The shared project's Web3Auth client ID (Sapphire Mainnet). Empty: no shared
 * mode, and pages without a clientId get Nostr-only sign-in as before.
 *
 * Never change it once users have signed in with it: keys are tied to the
 * clientId, so every shared-mode user would get a new, empty identity. To stop
 * offering shared sign-in, set SHARED_MODE_ON to false instead.
 */
export const SHARED_CLIENT_ID =
  'BAKo9U-mqZL27v6aACXOKvPxH7GtiKnOpJuEyEDrP4pVi_-a5_bk0fDO2zkeT80MYWz3Q0fAylT2RpuP42vQXlI';

/**
 * Off switch for shared mode that keeps SHARED_CLIENT_ID, so turning it back
 * on gives users the same keys. While off, shared-mode users can't sign in
 * with Google/Apple/X; those who exported their key keep their identity.
 */
export const SHARED_MODE_ON = true;

/** Build-time settings; absent outside Vite (tests run this file in Node). */
const env = ((import.meta as { env?: Record<string, string | undefined> }).env ?? {}) as Record<
  string,
  string | undefined
>;

/**
 * Preview builds only (#96): a test Web3Auth project stands in for the shared
 * one, so the global flows can be tried before launch. The preview workflow
 * sets VITE_PREVIEW=1 and the test project's client ID (and network, devnet by
 * default); production builds never do. The widget and the sign-in window then
 * say it's a test version: its identities aren't the real ones. Never the real
 * shared project on previews: they're built from PR branches, so the preview
 * address would collect real keys. A preview build ignores SHARED_CLIENT_ID,
 * and without a test project it has no shared sign-in at all.
 */
const PREVIEW_BUILD = env.VITE_PREVIEW === '1';
export const PREVIEW = PREVIEW_BUILD && !!env.VITE_PREVIEW_SHARED_CLIENT_ID;

/**
 * The hosted signer (#158): SHARED_CLIENT_ID applies only on its own origins,
 * or in a build told to act as it (VITE_HOSTED_SHARED=1, the tests). A
 * self-hosted copy would otherwise run the hosted project, whose allowlist
 * doesn't list it, and pause sign-in. It sets its own VITE_SHARED_CLIENT_ID.
 */
const here = typeof location === 'undefined' ? '' : location.origin;
const HOSTED = HOSTED_SIGNER_ORIGINS.includes(here) || env.VITE_HOSTED_SHARED === '1';

/** The client ID shared sign-in uses: the hosted one, a self-hosted copy's own, or a preview's test project. */
export const SHARED_SIGN_IN_CLIENT_ID = PREVIEW_BUILD
  ? (env.VITE_PREVIEW_SHARED_CLIENT_ID ?? '')
  : HOSTED
    ? SHARED_CLIENT_ID
    : (env.VITE_SHARED_CLIENT_ID ?? '').trim();

/** Its Web3Auth network: Sapphire Mainnet, or a preview's (devnet unless set). */
export const SHARED_SIGN_IN_NETWORK: 'sapphire_mainnet' | 'sapphire_devnet' =
  PREVIEW && env.VITE_PREVIEW_SHARED_NETWORK !== 'sapphire_mainnet'
    ? 'sapphire_devnet'
    : 'sapphire_mainnet';

/** Where users and site owners can fund shared mode. Empty: no link is shown. */
export const SUPPORT_URL = '';

/**
 * Origins that get no shared sign-in (abuse, or at the site's request), as
 * lowercase origins ("https://evil.example") or "*.example.com" for every
 * subdomain of a host. The operator can also block sites without a deploy,
 * through a list signed with the registry root key (src/lib/blocklist.ts).
 * Self-hosted builds can add entries with VITE_SHARED_BLOCKED_ORIGINS
 * (comma-separated).
 */
export const SHARED_BLOCKED_ORIGINS: readonly string[] = [];

const builtInBlocked = (): readonly string[] =>
  [
    ...SHARED_BLOCKED_ORIGINS,
    ...((import.meta.env?.VITE_SHARED_BLOCKED_ORIGINS as string | undefined) ?? '').split(','),
  ]
    .map((e) => e.trim().toLowerCase())
    .filter(Boolean);

/** True when `origin` matches an entry: the same origin, or a subdomain of a "*.host" entry. */
export function isOriginBlocked(origin: string, entries: readonly string[]): boolean {
  let normalized: string;
  let host: string;
  try {
    const url = new URL(origin);
    normalized = url.origin.toLowerCase();
    host = url.hostname.toLowerCase();
  } catch (_) {
    return false;
  }
  return entries.some((raw) => {
    const entry = raw.trim().toLowerCase();
    if (entry.startsWith('*.')) return host.endsWith(entry.slice(1));
    try {
      return new URL(entry).origin === normalized;
    } catch (_) {
      return false;
    }
  });
}

export interface SharedConfig {
  clientId: string;
  on: boolean;
  blocked: readonly string[];
}

/**
 * The shared project's clientId for a page, or '' when the page gets no shared
 * sign-in: shared mode is off, the page asked for Nostr-only sign-in, it passed
 * a clientId of its own, or its origin is blocked. A page that passes the
 * shared clientId itself is in shared mode too, so it can't be held to the
 * registry checks of an own clientId.
 */
export function sharedClientIdForConfig(
  config: SharedConfig,
  pageClientId: string,
  nostrOnly: boolean,
  parentOrigin: string
): string {
  if (!config.clientId || !config.on || nostrOnly) return '';
  if (pageClientId && pageClientId !== config.clientId) return '';
  return isOriginBlocked(parentOrigin, config.blocked) ? '' : config.clientId;
}

/** What the page would get without the block list: whether it asks for shared sign-in at all. */
export function wantsSharedSignIn(pageClientId: string, nostrOnly: boolean): boolean {
  return (
    sharedClientIdForConfig(
      { clientId: SHARED_SIGN_IN_CLIENT_ID, on: SHARED_MODE_ON, blocked: [] },
      pageClientId,
      nostrOnly,
      ''
    ) !== ''
  );
}

export function sharedClientIdFor(
  pageClientId: string,
  nostrOnly: boolean,
  parentOrigin: string
): string {
  return sharedClientIdForConfig(
    { clientId: SHARED_SIGN_IN_CLIENT_ID, on: SHARED_MODE_ON, blocked: builtInBlocked() },
    pageClientId,
    nostrOnly,
    parentOrigin
  );
}

/** Which Web3Auth project a page's sign-in uses, if any. */
export interface SignInMode {
  /** The signer's own project: the page passed no clientId. */
  readonly shared: boolean;
  readonly clientId: string;
  /** On the built-in block list: the page would get shared sign-in otherwise (#65). */
  readonly blockedBuiltIn: boolean;
}

export function signInMode(pageClientId: string, nostrOnly: boolean, origin: string): SignInMode {
  const sharedClientId = sharedClientIdFor(pageClientId, nostrOnly, origin);
  if (sharedClientId) return { shared: true, clientId: sharedClientId, blockedBuiltIn: false };
  return {
    shared: false,
    clientId: nostrOnly ? '' : pageClientId, // Nostr-only pages get no Web3Auth at all
    blockedBuiltIn: wantsSharedSignIn(pageClientId, nostrOnly),
  };
}
