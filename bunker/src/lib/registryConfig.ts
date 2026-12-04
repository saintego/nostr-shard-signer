import { DEFAULT_REGISTRY_RELAYS } from './nostr';

// The registry is fixed when the signer is built (VITE_ROOT_PUBKEY_HEX,
// VITE_REGISTRY_RELAYS), never by the embedding page: a page that could pick
// the root key could sign its own registry entry for any clientId (#59).
export const ROOT_PUBKEY_HEX = (import.meta.env.VITE_ROOT_PUBKEY_HEX ?? '').trim().toLowerCase();
export const ROOT_PUBKEY_VALID = /^[0-9a-f]{64}$/.test(ROOT_PUBKEY_HEX);
const PINNED_REGISTRY_RELAYS = (import.meta.env.VITE_REGISTRY_RELAYS ?? '')
  .split(',')
  .map((s) => s.trim())
  .filter(Boolean);
export const REGISTRY_RELAYS = PINNED_REGISTRY_RELAYS.length
  ? PINNED_REGISTRY_RELAYS
  : DEFAULT_REGISTRY_RELAYS;
