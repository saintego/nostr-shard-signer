// Keys, npubs and domains as they come in.
import { nip19 } from 'nostr-tools';

/** Convert a 64-char lowercase hex string to Uint8Array (32 bytes). */
function hexToBytes(hex) {
  if (typeof hex !== 'string' || hex.length !== 64 || !/^[0-9a-f]+$/.test(hex)) {
    throw new Error('Invalid 32-byte hex private key');
  }
  const arr = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    arr[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return arr;
}

/**
 * Decode ROOT_PRIVATE_KEY_HEX to a 32-byte Uint8Array.
 * Accepts either a 64-char lowercase hex string or a bech32 nsec.
 */
export function getRootPrivkeyBytes(env) {
  const raw = env.ROOT_PRIVATE_KEY_HEX;
  if (!raw) throw new Error('ROOT_PRIVATE_KEY_HEX is not set');
  if (typeof raw === 'string' && raw.startsWith('nsec1')) {
    const decoded = nip19.decode(raw);
    if (decoded.type !== 'nsec') throw new Error('ROOT_PRIVATE_KEY_HEX: expected nsec');
    return decoded.data; // already Uint8Array
  }
  return hexToBytes(raw.toLowerCase().trim());
}

/** Decode a bech32 npub to its 32-byte hex pubkey; falls back to raw hex. */
export function npubToHex(input) {
  if (typeof input !== 'string') return null;
  // Try bech32 npub first
  try {
    const decoded = nip19.decode(input);
    if (decoded.type === 'npub') return decoded.data;
  } catch (_) {}
  // Fall back: accept a raw 64-char lowercase hex pubkey
  if (isValidHexPubkey(input)) return input.toLowerCase();
  return null;
}

/**
 * Validate a hostname against RFC-1123 label rules.
 * Blocks bare IPs, localhost, and single-label hostnames.
 */
function isValidDomain(hostname) {
  return /^(?!-)(?:[a-zA-Z0-9-]{1,63}\.)+[a-zA-Z]{2,}$/.test(hostname);
}

/** Normalise a domain/origin input to an https:// origin string. */
export function normalizeDomain(input) {
  if (typeof input !== 'string' || !input) return null;
  try {
    const url = new URL(input.startsWith('http') ? input : `https://${input}`);
    if (url.protocol !== 'https:') return null; // only HTTPS origins
    if (!isValidDomain(url.hostname)) return null; // block IPs, localhost, bare names
    return url.origin.toLowerCase(); // e.g. "https://app.example.com"
  } catch (_) {
    return null;
  }
}

/** Validate that a hex string is a well-formed 32-byte public key. */
function isValidHexPubkey(str) {
  return typeof str === 'string' && /^[0-9a-f]{64}$/.test(str);
}
