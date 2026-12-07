// "Read and send private chats without asking", per site and identity (#252).
//
// Reading a NIP-17 message takes two decrypts (gift wrap, seal), and sending one
// takes a signed seal per recipient, so a prompt for each makes chat unusable. Once the user allows a site, chat decrypts run without a
// prompt. Only chat content: the signer looks at the decrypted text itself,
// before the page gets it. Anything else (app keys, vaults, private list
// entries, #63) asks as before, so this is no "decrypt anything" permission.

import * as nip44 from 'nostr-tools/nip44';
import {
  type Event,
  getEventHash,
  getPublicKey,
  type UnsignedEvent,
  verifyEvent,
} from 'nostr-tools/pure';
import type { RememberRequest } from './remember';

const SEAL = 13;
/**
 * The user's own copies of a chat's messages (#293, #297): chat and file
 * messages (NIP-17), reactions, deletions, edits, Marmot group invitations,
 * and hide, mute and app data in a chat (43, 44, 78). Only these:
 * other apps keep private data encrypted to the user too (drafts, NIP-37), and
 * it can look like a message the user wrote.
 */
const OWN_CHAT_KINDS: ReadonlySet<number> = new Set([5, 7, 14, 15, 43, 44, 78, 444, 1009]);

/**
 * Whether decrypted text is a signed seal, or a message inside one written by
 * `peer`. A message from someone else is chat content whatever its kind (#293):
 * the seal proves who wrote it. `self`: the user's own key, whose copies keep to
 * the chat kinds.
 */
export function isChatContent(plaintext: string, peer: string, self?: string): boolean {
  try {
    const event = JSON.parse(plaintext) as Partial<Event> | null;
    if (!event || typeof event !== 'object') return false;
    if (event.kind === SEAL) return verifyEvent(event as Event);
    if (typeof event.kind !== 'number' || 'sig' in event) return false;
    if (event.pubkey !== peer) return false; // NIP-17: the seal's author wrote it
    if ((self === undefined || peer === self) && !OWN_CHAT_KINDS.has(event.kind)) return false;
    return event.id === undefined || event.id === getEventHash(event as UnsignedEvent);
  } catch {
    return false; // not JSON, or not an event
  }
}

/**
 * Whether the request signs a seal (NIP-59): how a private message is sent. Its
 * text is encrypted to the recipient, who isn't named, so it can't be shown. A
 * seal has no tags and is of no use outside a private message.
 */
export function isSealRequest(method: string, params: string[]): boolean {
  if (method !== 'sign_event') return false;
  try {
    const event = JSON.parse(params[0] ?? '') as { kind?: unknown; tags?: unknown };
    return event.kind === SEAL && Array.isArray(event.tags) && event.tags.length === 0;
  } catch {
    return false;
  }
}

/** The prompt's chat part, if the request reads or sends a private chat message; `strict`: "don't ask again" starts unticked. */
export const chatRequest = (
  method: string,
  params: string[],
  secretKey: Uint8Array,
  pubkey: string,
  strict: boolean
): RememberRequest | undefined =>
  isSealRequest(method, params) || isChatDecrypt(method, params, secretKey)
    ? { pubkey, what: 'chats', preselected: !strict }
    : undefined;

/** Whether the request decrypts chat content. Only NIP-44: NIP-04 text can't be told apart. */
export function isChatDecrypt(method: string, params: string[], secretKey: Uint8Array): boolean {
  if (method !== 'nip44_decrypt') return false;
  const [peer, ciphertext] = params;
  if (typeof peer !== 'string' || typeof ciphertext !== 'string') return false;
  try {
    return isChatContent(
      nip44.decrypt(ciphertext, nip44.getConversationKey(secretKey, peer)),
      peer,
      getPublicKey(secretKey)
    );
  } catch {
    return false; // can't be decrypted: the normal path reports it
  }
}

const storageKey = (origin: string, pubkey: string) => `nss_chat_access:${origin}:${pubkey}`;

export function areChatsAllowed(origin: string, pubkey: string): boolean {
  try {
    return localStorage.getItem(storageKey(origin, pubkey)) === '1';
  } catch {
    return false;
  }
}

export function setChatsAllowed(origin: string, pubkey: string, allowed: boolean): void {
  try {
    if (allowed) localStorage.setItem(storageKey(origin, pubkey), '1');
    else localStorage.removeItem(storageKey(origin, pubkey));
  } catch {
    // storage blocked: the next message asks again
  }
}
