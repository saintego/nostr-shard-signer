// Pure list builder for the unified account/identity switcher (#307, D14):
// combines all cached global accounts' identities with an optional connected
// external signer (NIP-07 extension or NIP-46 bunker).

import type { SiteCache } from './siteCache';

export interface SwitchableIdentity {
  /** Stable key across accounts (e.g. `${storeKey}:${pubkey}` or `wnj:${pubkey}`). */
  readonly id: string;
  readonly pubkey: string;
  readonly label: string | null;
  readonly source: 'oauth' | 'external';
  /** Present for cached global accounts; identifies which account owns this identity. */
  readonly storeKey?: string;
}

/**
 * Builds the flat list of identities the user can switch between on this site,
 * plus the `id` of the currently active one.
 */
export function buildAccountList(params: {
  readonly accounts: readonly SiteCache[];
  readonly activeStoreKey: string | null;
  readonly activePubkey: string | null;
  readonly wnjPubkey: string | null;
  readonly wnjActive: boolean;
}): {
  readonly items: readonly SwitchableIdentity[];
  readonly activeId: string;
  readonly loginCount: number;
} {
  const items: SwitchableIdentity[] = [];
  for (const account of params.accounts) {
    for (const identity of account.identities) {
      items.push({
        id: `${account.storeKey}:${identity.pubkey}`,
        pubkey: identity.pubkey,
        label: identity.label,
        source: 'oauth',
        storeKey: account.storeKey,
      });
    }
  }
  if (params.wnjPubkey) {
    items.push({
      id: `wnj:${params.wnjPubkey}`,
      pubkey: params.wnjPubkey,
      label: null,
      source: 'external',
    });
  }
  const activeId =
    params.wnjActive && params.wnjPubkey
      ? `wnj:${params.wnjPubkey}`
      : params.activeStoreKey && params.activePubkey
        ? `${params.activeStoreKey}:${params.activePubkey}`
        : '';
  const loginCount = params.accounts.length + (params.wnjPubkey ? 1 : 0);
  return { items, activeId, loginCount };
}
